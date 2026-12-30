//! A request of an application, from the browser that brings it to the
//! tokens (ADR-0047, sections 1 to 3).
//!
//! 1. [`Federation::begin`]: the request is checked and kept under a
//!    single-use identifier; the browser goes to the portal with it.
//!    Nothing is read again from the browser.
//! 2. [`Federation::pending`], [`Federation::answer`]: the person, signed in
//!    to the portal, chooses the account; the grant, its consumption, the
//!    session and the code are written in one transaction.
//! 3. [`Federation::token`]: the server of the application proves who it is
//!    and exchanges the code, once.
//! 4. [`Federation::userinfo`].
//!
//! A SAML request ([`super::saml`]) shares the second step.

use std::net::SocketAddr;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_authn::provider::{self, ClientProof, Head, IdClaims, OauthError, TokenRequest};
use ostena_common::api::federation::{FederatedAccount, PendingFederation};
use ostena_common::secret::SecretString;
use ostena_crypto::assertion::PublicKey;
use ostena_crypto::{constant_time_eq, sha256};
use ostena_policy::{Origin, Protocol};
use ostena_tunnel::Uuid;
use serde_json::{Map, Value, json};

use super::clients::{attribute, first_use};
use super::saml::Decided;
use super::{FedCode, Federation, TOKEN_PATH, new_id, new_token};
use crate::access::Refusal;
use crate::access::federated::{Entry, enter};
use crate::audit;
use crate::error::CoreError;
use crate::policy;
use crate::store::{i64_of, truncate, unix_now, uuid};
use crate::web::session::SessionRecord;

/// How long a request waits for its person, seconds.
pub const REQUEST_SECS: u64 = 600;
/// Most requests waiting at once.
const MAX_REQUESTS: i64 = 4096;
/// Life of a code, seconds.
pub const CODE_SECS: u64 = 60;
/// Life of the two tokens, seconds.
pub const TOKEN_SECS: u64 = 300;

/// Why a step is refused.
#[derive(Debug)]
pub enum Refused {
    /// By the protocol; the reason goes to the audit chain only.
    Federation(FedCode, String),
    /// By the access decision.
    Access(Refusal),
    /// The application wants a more recent authentication.
    TooOld,
    /// The core failed.
    Core(CoreError),
}

impl Refused {
    /// The code and the sentence for a person who is not at the portal.
    pub(crate) fn told(&self) -> (&'static str, &'static str) {
        match self {
            Self::Federation(code, _) => (code.as_str(), code.label()),
            Self::TooOld => (
                FedCode::Request.as_str(),
                "l'application demande une authentification plus récente : \
                 authentifiez-vous de nouveau au portail, puis rouvrez-la",
            ),
            Self::Access(refusal) => (refusal.code, "accès refusé"),
            Self::Core(e) => (e.code(), "Ostena ne peut pas répondre pour l'instant"),
        }
    }
}

impl std::convert::From<CoreError> for Refused {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl std::convert::From<sqlx::Error> for Refused {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

pub(super) fn refused(code: FedCode, reason: impl Into<String>) -> Refused {
    Refused::Federation(code, reason.into())
}

pub(super) fn expired() -> Refused {
    refused(
        FedCode::Expired,
        "demande inconnue, expirée ou déjà utilisée",
    )
}

/// The tokens given for a code.
pub struct Tokens {
    access: SecretString,
    id: String,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tokens")
    }
}

impl Tokens {
    /// The answer to the server of the application.
    pub fn body(&self) -> Value {
        // SECRET-EXPOSURE: the access token, for the application it is for.
        #[expect(clippy::disallowed_methods)]
        let access = self.access.expose_secret();
        json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": TOKEN_SECS,
            "id_token": self.id,
            "scope": "openid",
        })
    }
}

/// An application, as a request needs it.
pub(super) struct Client {
    pub(super) id: Uuid,
    pub(super) resource: String,
    pub(super) rsa: bool,
    /// Opened by an agent, never directly.
    pub(super) by_agent: bool,
}

/// A request to keep while its person signs in.
pub(super) struct Kept {
    pub(super) client: Uuid,
    pub(super) redirect_uri: String,
    /// `state`, or the `RelayState` of SAML.
    pub(super) state: Option<String>,
    pub(super) nonce: Option<String>,
    pub(super) challenge: Option<String>,
    pub(super) max_age: Option<u64>,
    /// The `ID` of a SAML request, and whether its answer must say
    /// « unspecified ».
    pub(super) saml: Option<(String, bool)>,
}

/// A request checked.
pub(super) enum Read<K, B> {
    /// For its person.
    Kept(K),
    /// Refused by its protocol: this goes back to the application.
    Back(B),
}

/// Who brings the request of an application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum From {
    /// The browser of a person, or a server of the application.
    Peer(SocketAddr),
    /// An agent, for a session it opened.
    Agent(Uuid),
}

/// The attributes given to an application, their names replaced.
pub(super) fn attributes(
    declared: &[String],
    (account, user, display_name): (&str, &str, &str),
) -> Vec<(String, String)> {
    declared
        .iter()
        .filter_map(|text| attribute(text).ok())
        .map(|(name, value)| (name.to_owned(), fill(value, (account, user, display_name))))
        .collect()
}

/// `value` with each name replaced once: what a name brings is not read
/// again.
fn fill(value: &str, (account, user, display_name): (&str, &str, &str)) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let names = [
            ("{account}", account),
            ("{user.name}", user),
            ("{user.display_name}", display_name),
        ];
        if let Some((name, with)) = names.iter().find(|(name, _)| rest.starts_with(name)) {
            out.push_str(with);
            rest = &rest[name.len()..];
        } else {
            out.push('{');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

impl Federation {
    pub(super) fn refusal(&self, client: Option<&Client>, code: &str, reason: &str, from: From) {
        let (kind, actor) = match from {
            From::Peer(peer) => (ActorKind::Peer, peer.to_string()),
            From::Agent(agent) => (ActorKind::Agent, agent.to_string()),
        };
        let mut event = Event::new(EventKind::FederationRefused, Outcome::Refused, kind, actor)
            .text(field::CODE, code)
            .text(field::REASON, truncate(reason));
        if let Some(client) = client {
            event = event
                .uuid(field::FEDERATION_CLIENT, client.id.to_bytes())
                .text(field::RESOURCE, truncate(&client.resource));
        }
        self.recorder.emit(event);
    }

    /// Reads the authorization request `query` and says where the browser
    /// goes: the portal, or back to the application with an error.
    ///
    /// # Errors
    ///
    /// [`Refused`] for an application or an address of return unknown: the
    /// browser then stays at Ostena.
    pub async fn begin(&self, query: &str, peer: SocketAddr) -> Result<String, Refused> {
        let from = From::Peer(peer);
        match self.read(query, from).await? {
            Read::Back(location) => Ok(location),
            Read::Kept((client, request)) => {
                self.direct(&client, from)?;
                self.keep(&request, unix_now()).await
            }
        }
    }

    /// Refuses an application that an agent opens: the assertion never
    /// goes by the browser of the person.
    pub(super) fn direct(&self, client: &Client, from: From) -> Result<(), Refused> {
        if !client.by_agent {
            return Ok(());
        }
        let code = FedCode::ByAgent;
        self.refusal(Some(client), code.as_str(), code.label(), from);
        Err(refused(code, code.label()))
    }

    /// Checks the authorization request `query`.
    pub(super) async fn read(
        &self,
        query: &str,
        from: From,
    ) -> Result<Read<(Client, Kept), String>, Refused> {
        let head = Head::parse(query)
            .map_err(|_| refused(FedCode::Request, "client_id ou redirect_uri illisible"))?;
        let unknown = || {
            refused(
                FedCode::UnknownClient,
                "application ou adresse de retour inconnue",
            )
        };
        let id = uuid(&head.client_id).map_err(|_| unknown())?;
        let row = sqlx::query!(
            r#"SELECT r.name, c.redirect_uris, c.pkce_required, c.rsa,
                      r.web_mode IS NOT NULL AS "by_agent!"
               FROM federation_client c JOIN resource r ON r.id = c.resource_id
               WHERE c.id = $1::text::uuid AND c.protocol = 'oidc' AND c.removed_at IS NULL
                 AND r.disabled_at IS NULL"#,
            id.to_string(),
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(unknown)?;
        let client = Client {
            id,
            resource: row.name,
            rsa: row.rsa,
            by_agent: row.by_agent,
        };
        if !row.redirect_uris.contains(&head.redirect_uri) {
            self.refusal(
                Some(&client),
                FedCode::UnknownClient.as_str(),
                &format!("adresse de retour non déclarée : {}", head.redirect_uri),
                from,
            );
            return Err(unknown());
        }
        if self.signer(client.rsa).is_none() {
            let code = FedCode::NoRsaKey;
            self.refusal(Some(&client), code.as_str(), code.label(), from);
            return Err(refused(code, code.label()));
        }
        // Without PKCE, the nonce is what ties the code to its request
        // (RFC 9700, section 2.1.1).
        let request = head.request(row.pkce_required).and_then(|r| {
            if r.challenge.is_none() && r.nonce.is_none() {
                Err(OauthError::InvalidRequest)
            } else {
                Ok(r)
            }
        });
        let request = match request {
            Ok(request) => request,
            Err(error) => {
                // A silent renewal: the answer is always to ask the person.
                if error != OauthError::LoginRequired {
                    self.refusal(
                        Some(&client),
                        FedCode::Request.as_str(),
                        &error.to_string(),
                        from,
                    );
                }
                let state = head.state();
                return Ok(Read::Back(provider::error_location(
                    &head.redirect_uri,
                    error,
                    state.as_deref(),
                    &self.issuer,
                )));
            }
        };
        let kept = Kept {
            client: id,
            redirect_uri: head.redirect_uri,
            state: request.state,
            nonce: request.nonce,
            challenge: request.challenge,
            max_age: request.max_age,
            saml: None,
        };
        Ok(Read::Kept((client, kept)))
    }

    /// Keeps `request`; where the browser goes to answer it.
    pub(super) async fn keep(&self, request: &Kept, now: u64) -> Result<String, Refused> {
        let id = new_id()?;
        let kept =
            sqlx::query!(
            "INSERT INTO federation_request (id, client_id, redirect_uri, state, nonce, challenge,
                                             max_age, created_at, expires_at, saml_id,
                                             saml_unspecified)
             SELECT $1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8, $9, $11, $12
             WHERE (SELECT count(*) FROM federation_request WHERE expires_at > $8) < $10",
            id.to_string(),
            request.client.to_string(),
            &request.redirect_uri,
            request.state.as_deref(),
            request.nonce.as_deref(),
            request.challenge.as_deref(),
            request.max_age.map(i64_of),
            i64_of(now),
            i64_of(now + REQUEST_SECS),
            MAX_REQUESTS,
            request.saml.as_ref().map(|(id, _)| id.as_str()),
            request.saml.as_ref().is_some_and(|(_, unspecified)| *unspecified),
        )
            .execute(&self.pool)
            .await?
            .rows_affected();
        if kept == 0 {
            return Err(refused(FedCode::Busy, FedCode::Busy.label()));
        }
        Ok(format!("{}/#federation={id}", self.portal))
    }

    /// The request `id`, for the person who signed in: the application, and
    /// the accounts it may be entered with now.
    ///
    /// # Errors
    ///
    /// [`Refused`].
    pub async fn pending(
        &self,
        session: &SessionRecord,
        id: Uuid,
        origin: Origin,
    ) -> Result<PendingFederation, Refused> {
        let now = unix_now();
        let row = sqlx::query!(
            r#"SELECT r.id::text AS "resource_id!", r.name, r.display_name, q.max_age, q.created_at
               FROM federation_request q
               JOIN federation_client c ON c.id = q.client_id AND c.removed_at IS NULL
               JOIN resource r ON r.id = c.resource_id
               WHERE q.id = $1::text::uuid AND q.expires_at > $2"#,
            id.to_string(),
            i64_of(now),
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(expired)?;
        let (_, entries) = self
            .policies
            .catalog(session.user, origin, now)
            .ok_or_else(|| {
                Refused::Core(CoreError::Policy {
                    code: "POL-E003",
                    message: "aucune politique d'accès en place".into(),
                })
            })?;
        let ids: Vec<String> = entries
            .iter()
            .filter(|e| e.protocol == Protocol::Web && !e.window_closed && !e.elsewhere)
            .map(|e| policy::uuid_of(e.account.0).to_string())
            .collect();
        let accounts = sqlx::query_scalar!(
            "SELECT name FROM target_account
             WHERE id = ANY($1::text[]::uuid[]) AND resource_id = $2::text::uuid
               AND disabled_at IS NULL ORDER BY name",
            &ids,
            row.resource_id,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(PendingFederation {
            resource: row.name,
            display_name: row.display_name,
            accounts: accounts
                .into_iter()
                .map(|account| FederatedAccount { account })
                .collect(),
            reauthenticate: too_old(session.authenticated_at, row.max_age, row.created_at),
        })
    }

    /// The person of `session` gives the request `id` up: where the browser
    /// goes.
    ///
    /// # Errors
    ///
    /// [`Refused`].
    pub async fn decline(&self, session: &SessionRecord, id: Uuid) -> Result<String, Refused> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query!(
            r#"DELETE FROM federation_request WHERE id = $1::text::uuid AND expires_at > $2
             RETURNING client_id::text AS "client!", redirect_uri, state, saml_id,
                       saml_unspecified"#,
            id.to_string(),
            i64_of(unix_now()),
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(expired)?;
        let location = if let Some(saml_id) = &row.saml_id {
            let decided = Decided {
                client: uuid(&row.client)?,
                by: session,
                session: None,
                saml_id,
                relay_state: row.state.as_deref(),
                unspecified: row.saml_unspecified,
            };
            self.decided(&mut tx, id, &decided).await?
        } else {
            provider::error_location(
                &row.redirect_uri,
                OauthError::AccessDenied,
                row.state.as_deref(),
                &self.issuer,
            )
        };
        tx.commit().await?;
        Ok(location)
    }

    /// The person of `session` enters with `account`: the grant, consumed,
    /// the session and the code, in one transaction; where the browser goes.
    /// A refusal leaves the request for another account.
    ///
    /// # Errors
    ///
    /// [`Refused`].
    pub async fn answer(
        &self,
        session: &SessionRecord,
        id: Uuid,
        account: &str,
        peer: SocketAddr,
    ) -> Result<String, Refused> {
        let now = unix_now();
        let mut tx = self.pool.begin().await?;
        let q = sqlx::query!(
            r#"DELETE FROM federation_request q
               USING federation_client c, resource r
               WHERE q.id = $1::text::uuid AND q.expires_at > $2
                 AND c.id = q.client_id AND c.removed_at IS NULL AND r.id = c.resource_id
               RETURNING c.id::text AS "client!", r.name, c.rsa, q.redirect_uri, q.state, q.nonce,
                         q.challenge, q.max_age, q.created_at, q.saml_id,
                         q.saml_unspecified"#,
            id.to_string(),
            i64_of(now),
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(expired)?;
        if too_old(session.authenticated_at, q.max_age, q.created_at) {
            return Err(Refused::TooOld);
        }
        let client = Client {
            id: uuid(&q.client)?,
            resource: q.name,
            rsa: q.rsa,
            by_agent: false,
        };
        let address = peer.to_string();
        let entry = Entry {
            subject: session.user,
            login_session: session.login_session,
            resource: &client.resource,
            account,
            client_address: &address,
        };
        let entered = enter(
            &mut tx,
            &self.pool,
            &self.policies,
            &self.grants,
            &entry,
            now,
        )
        .await
        .map_err(|refusal| {
            self.refusal(
                Some(&client),
                refusal.code,
                &refusal.reason,
                From::Peer(peer),
            );
            Refused::Access(refusal)
        })?;
        let (sid, mut events) = self
            .superseded(&mut tx, &client, &entry, entered.session, now)
            .await?;
        sqlx::query!(
            "INSERT INTO federation_session (session_id, client_id, sid)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid)",
            entered.session.to_string(),
            client.id.to_string(),
            sid.to_string(),
        )
        .execute(&mut *tx)
        .await?;
        let request = Kept {
            client: client.id,
            redirect_uri: q.redirect_uri,
            state: q.state,
            nonce: q.nonce,
            challenge: q.challenge,
            max_age: None,
            saml: q.saml_id.map(|id| (id, q.saml_unspecified)),
        };
        let location = self
            .entering(&mut tx, session, (id, entered.session), &request, now)
            .await?;
        events.push(
            entered
                .event
                .uuid(field::FEDERATION_CLIENT, client.id.to_bytes()),
        );
        // Granting, last statement before the commit.
        let appended = audit::append_many(&mut tx, events).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&appended);
        tracing::info!(
            event = "federation.asserted",
            session = %entered.session,
            client = %client.id,
            ends_at = entered.ends_at,
            "accès fédéré ouvert"
        );
        Ok(location)
    }

    /// Keeps what the application of `request`, whose identifier is `id`,
    /// gets for the session `opened`; where the browser goes.
    async fn entering(
        &self,
        tx: &mut audit::Tx<'_>,
        by: &SessionRecord,
        (id, opened): (Uuid, Uuid),
        request: &Kept,
        now: u64,
    ) -> Result<String, CoreError> {
        let Some((saml_id, unspecified)) = &request.saml else {
            return self
                .code(tx, by.authenticated_at, opened, request, now)
                .await;
        };
        let decided = Decided {
            client: request.client,
            by,
            session: Some(opened),
            saml_id,
            relay_state: request.state.as_deref(),
            unspecified: *unspecified,
        };
        self.decided(tx, id, &decided).await
    }

    /// Draws the code of `request` for the session `opened`; where the
    /// browser takes it.
    pub(super) async fn code(
        &self,
        tx: &mut audit::Tx<'_>,
        authenticated_at: u64,
        opened: Uuid,
        request: &Kept,
        now: u64,
    ) -> Result<String, CoreError> {
        let (code, digest) = new_token("")?;
        sqlx::query!(
            "INSERT INTO federation_code (code_sha256, session_id, redirect_uri, challenge, nonce,
                                          auth_time, expires_at)
             VALUES ($1, $2::text::uuid, $3, $4, $5, $6, $7)",
            &digest[..],
            opened.to_string(),
            &request.redirect_uri,
            request.challenge.as_deref(),
            request.nonce.as_deref(),
            i64_of(authenticated_at),
            i64_of(now + CODE_SECS),
        )
        .execute(&mut **tx)
        .await?;
        // SECRET-EXPOSURE: the code, for the application it is for.
        #[expect(clippy::disallowed_methods)]
        let code = code.expose_secret();
        Ok(provider::code_location(
            &request.redirect_uri,
            code,
            request.state.as_deref(),
            &self.issuer,
        ))
    }

    /// Closes what `session` renews, open for the same login session and
    /// account, without telling the application: it knows both by the same
    /// `sid`, returned with the records to append.
    async fn superseded(
        &self,
        tx: &mut audit::Tx<'_>,
        client: &Client,
        entry: &Entry<'_>,
        session: Uuid,
        now: u64,
    ) -> Result<(Uuid, Vec<Event>), CoreError> {
        let rows = sqlx::query!(
            r#"UPDATE access_session s SET closed_at = GREATEST(opened_at, $4),
                      close_reason = 'renewed', bytes_to_target = 0, bytes_from_target = 0
               FROM federation_session f, access_grant g
               WHERE f.session_id = s.id AND g.jti = s.jti AND s.closed_at IS NULL
                 AND s.cut_at IS NULL AND f.client_id = $1::text::uuid
                 AND g.login_session_id = $2::text::uuid AND g.account = $3
                 AND s.id <> $5::text::uuid
               RETURNING s.id::text AS "id!", f.sid::text AS "sid!""#,
            client.id.to_string(),
            entry.login_session.to_string(),
            entry.account,
            i64_of(now),
            session.to_string(),
        )
        .fetch_all(&mut **tx)
        .await?;
        let sid = match rows.first() {
            Some(row) => uuid(&row.sid)?,
            None => new_id()?,
        };
        let events = rows
            .iter()
            .map(|r| {
                Ok(super::sessions::closed_event(
                    uuid(&r.id)?,
                    client.id,
                    "renewed",
                ))
            })
            .collect::<Result<_, CoreError>>()?;
        Ok((sid, events))
    }

    /// The application that `request` comes from, if it proves it.
    async fn authenticate(&self, request: &TokenRequest, now: u64) -> Result<Client, Refused> {
        let refuse = |reason: &str| refused(FedCode::ClientProof, reason);
        let id = uuid(&request.client_id).map_err(|_| refuse("client_id inconnu"))?;
        let row = sqlx::query!(
            r#"SELECT r.name, c.rsa, c.secret_sha256, c.key_p256
               FROM federation_client c JOIN resource r ON r.id = c.resource_id
               WHERE c.id = $1::text::uuid AND c.removed_at IS NULL AND r.disabled_at IS NULL"#,
            id.to_string(),
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| refuse("client_id inconnu"))?;
        match (&request.proof, row.secret_sha256, row.key_p256) {
            (ClientProof::Basic(secret) | ClientProof::Post(secret), Some(expected), None) => {
                if !constant_time_eq(&sha256::digest(secret.as_bytes()), &expected) {
                    return Err(refuse("secret différent"));
                }
            }
            (ClientProof::Jwt(token), None, Some(key)) => {
                let key = <[u8; 65]>::try_from(key.as_slice())
                    .map_err(|_| CoreError::Database("clé d'application illisible".into()))?;
                let endpoint = format!("{}{TOKEN_PATH}", self.issuer);
                let seen = provider::check_client_assertion(
                    token,
                    &PublicKey::P256(key),
                    &request.client_id,
                    &[&self.issuer, &endpoint],
                    now,
                )
                .map_err(|_| refuse("private_key_jwt refusé"))?;
                // On its own: used, whatever becomes of the request.
                let mut tx = self.pool.begin().await?;
                let first = first_use(&mut tx, id, &seen.jti, i64_of(seen.forget_at)).await?;
                tx.commit().await?;
                if !first {
                    return Err(refuse("private_key_jwt déjà présenté"));
                }
            }
            _ => return Err(refuse("autre preuve que celle déclarée")),
        }
        Ok(Client {
            id,
            resource: row.name,
            rsa: row.rsa,
            by_agent: false,
        })
    }

    /// Exchanges the code of `request`, once.
    ///
    /// # Errors
    ///
    /// The error for the application; its cause is in the audit chain.
    pub async fn token(
        &self,
        body: &str,
        authorization: Option<&str>,
        peer: SocketAddr,
    ) -> Result<Tokens, OauthError> {
        let now = unix_now();
        let request = TokenRequest::parse(body, authorization)?;
        let client = match self.authenticate(&request, now).await {
            Ok(client) => client,
            Err(e) => return Err(self.token_refused(None, e, peer)),
        };
        self.redeem(&client, &request, now)
            .await
            .map_err(|e| self.token_refused(Some(&client), e, peer))
    }

    fn token_refused(&self, client: Option<&Client>, e: Refused, peer: SocketAddr) -> OauthError {
        match e {
            Refused::Federation(code, reason) => {
                self.refusal(client, code.as_str(), &reason, From::Peer(peer));
                if code == FedCode::ClientProof {
                    OauthError::InvalidClient
                } else {
                    OauthError::InvalidGrant
                }
            }
            Refused::Core(e) => {
                tracing::error!(event = "federation.token_failed", code = e.code(), "{e}");
                OauthError::Unavailable
            }
            Refused::Access(_) | Refused::TooOld => OauthError::InvalidGrant,
        }
    }

    /// The code of `digest` came a second time: the token it gave no longer
    /// opens anything, and the record says it.
    async fn replayed(
        &self,
        mut tx: audit::Tx<'_>,
        client: &Client,
        digest: &[u8; 32],
        session: Uuid,
        jti: Vec<u8>,
    ) -> Result<(), CoreError> {
        sqlx::query!(
            "UPDATE federation_code SET token_expires_at = 0
             WHERE code_sha256 = $1 AND token_sha256 IS NOT NULL",
            &digest[..],
        )
        .execute(&mut *tx)
        .await?;
        let event = Event::new(
            EventKind::FederationCodeReplayed,
            Outcome::Refused,
            ActorKind::Core,
            audit::CORE_ACTOR,
        )
        .uuid(field::FEDERATION_CLIENT, client.id.to_bytes())
        .text(field::RESOURCE, truncate(&client.resource))
        .uuid(field::ACCESS_SESSION, session.to_bytes())
        .bytes(field::JTI, jti);
        // Protective, last statement before the commit.
        let appended = audit::append_protective(&mut tx, event).await;
        tx.commit().await?;
        if let Some(appended) = appended {
            self.recorder.critical(&[appended]);
        }
        tracing::warn!(event = "federation.code_replayed", client = %client.id, session = %session, "code d'autorisation présenté deux fois : jeton d'accès révoqué");
        Ok(())
    }

    async fn redeem(
        &self,
        client: &Client,
        request: &TokenRequest,
        now: u64,
    ) -> Result<Tokens, Refused> {
        let digest = sha256::digest(request.code.as_bytes());
        let refuse = |reason: &str| refused(FedCode::Code, reason);
        let mut tx = self.pool.begin().await?;
        let c = sqlx::query!(
            r#"SELECT k.session_id::text AS "session!", k.redirect_uri, k.challenge, k.nonce,
                      k.auth_time, k.expires_at, k.used_at IS NOT NULL AS "used!",
                      f.sid::text AS "sid!", s.jti, g.account, c.attributes, u.name, u.display_name,
                      (s.closed_at IS NULL AND s.cut_at IS NULL AND NOT s.deadline_refused
                       AND s.deadline_at > $3) AS "open!"
               FROM federation_code k
               JOIN federation_session f ON f.session_id = k.session_id
               JOIN federation_client c ON c.id = f.client_id
               JOIN access_session s ON s.id = k.session_id
               JOIN access_grant g ON g.jti = s.jti
               JOIN login_session l ON l.id = g.login_session_id
               JOIN app_user u ON u.id = l.user_id
               WHERE k.code_sha256 = $1 AND f.client_id = $2::text::uuid
               FOR UPDATE OF k"#,
            &digest[..],
            client.id.to_string(),
            i64_of(now),
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| refuse("code inconnu"))?;
        let session = uuid(&c.session)?;
        if c.used {
            self.replayed(tx, client, &digest, session, c.jti).await?;
            return Err(refuse("code déjà utilisé"));
        }
        if c.expires_at <= i64_of(now) || !c.open {
            return Err(refuse("code expiré, ou session terminée"));
        }
        if c.redirect_uri != request.redirect_uri
            || !provider::verifier_fits(c.challenge.as_deref(), request.verifier.as_deref())
        {
            return Err(refuse("code d'une autre demande (redirect_uri ou PKCE)"));
        }
        let signer = self
            .signer(client.rsa)
            .ok_or_else(|| refused(FedCode::NoRsaKey, FedCode::NoRsaKey.label()))?;
        let given = attributes(&c.attributes, (&c.account, &c.name, &c.display_name));
        let id = provider::id_token(
            signer,
            &IdClaims {
                issuer: &self.issuer,
                subject: &c.account,
                client_id: &request.client_id,
                issued_at: now,
                expires_at: now + TOKEN_SECS,
                auth_time: u64::try_from(c.auth_time).unwrap_or(0),
                nonce: c.nonce.as_deref(),
                // Both factors open every session of the portal.
                amr: &["mfa"],
                sid: &c.sid,
                attributes: &given,
            },
        )
        .map_err(|e| CoreError::Keys(format!("signature de l'assertion : {e}")))?;
        let (access, token_sha256) = new_token("")?;
        sqlx::query!(
            "UPDATE federation_code SET used_at = $2, token_sha256 = $3, token_expires_at = $4
             WHERE code_sha256 = $1",
            &digest[..],
            i64_of(now),
            &token_sha256[..],
            i64_of(now + TOKEN_SECS),
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.recorder.emit(
            Event::new(
                EventKind::FederationTokenIssued,
                Outcome::Success,
                ActorKind::Core,
                audit::CORE_ACTOR,
            )
            .uuid(field::FEDERATION_CLIENT, client.id.to_bytes())
            .text(field::RESOURCE, truncate(&client.resource))
            .uuid(field::ACCESS_SESSION, session.to_bytes())
            .bytes(field::JTI, c.jti),
        );
        Ok(Tokens { access, id })
    }

    /// What the access token `token` tells: the account and its attributes,
    /// while the session is open.
    ///
    /// # Errors
    ///
    /// The error for the application.
    pub async fn userinfo(&self, token: &str) -> Result<Value, OauthError> {
        let row = sqlx::query!(
            r#"SELECT g.account, c.attributes, u.name, u.display_name
               FROM federation_code k
               JOIN federation_session f ON f.session_id = k.session_id
               JOIN federation_client c ON c.id = f.client_id AND c.removed_at IS NULL
               JOIN access_session s ON s.id = k.session_id
               JOIN access_grant g ON g.jti = s.jti
               JOIN login_session l ON l.id = g.login_session_id
               JOIN app_user u ON u.id = l.user_id
               WHERE k.token_sha256 = $1 AND k.token_expires_at > $2
                 AND s.closed_at IS NULL AND s.cut_at IS NULL AND NOT s.deadline_refused
                 AND s.deadline_at > $2"#,
            &sha256::digest(token.as_bytes())[..],
            i64_of(unix_now()),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| {
            tracing::error!(event = "federation.userinfo_failed", "{e}");
            OauthError::Unavailable
        })?
        .ok_or(OauthError::InvalidToken)?;
        let given = attributes(
            &row.attributes,
            (&row.account, &row.name, &row.display_name),
        );
        let mut claims: Map<String, Value> = provider::attribute_claims(&given);
        claims.insert("sub".to_owned(), json!(row.account));
        Ok(Value::Object(claims))
    }
}

/// Whether the application of a request made at `created_at` wants the
/// person, who did at `authenticated_at`, to authenticate again.
pub(super) fn too_old(authenticated_at: u64, max_age: Option<i64>, created_at: i64) -> bool {
    max_age.is_some_and(|age| i64_of(authenticated_at) < created_at.saturating_sub(age))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_filled_once() {
        let declared = [
            "groups=admins".to_owned(),
            "name={user.display_name} ({user.name}/{account})".to_owned(),
        ];
        assert_eq!(
            attributes(&declared, ("root", "alice", "Alice {account}")),
            [
                ("groups".to_owned(), "admins".to_owned()),
                ("name".to_owned(), "Alice {account} (alice/root)".to_owned()),
            ]
        );
    }
}
