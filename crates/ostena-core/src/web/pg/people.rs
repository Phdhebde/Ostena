//! The people in the PostgreSQL store (ADR-0052): the portal side of
//! [`crate::people`].

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;

use hyper::StatusCode;
use ostena_common::api::administration::Permission;
use ostena_common::api::people::{
    InvitationAcceptance, InvitationToken, InvitationView, MAX_LISTED_ACCESSES, PersonAccess,
    PersonDetail, PersonItem, PersonList,
};
use ostena_common::api::portal::{CatalogItem, Created};
use ostena_common::api::web::SessionRequest;
use ostena_tunnel::Uuid;

use super::{PgWebBackend, broken};
use crate::credential::MIN_PASSWORD_CHARS;
use crate::error::CoreError;
use crate::inventory::Admin;
use crate::people::{self, PeopleCode, PeopleError, administration, groups, invitations};
use crate::policy;
use crate::store::{unix_now, uuid};
use crate::web::people::{PeopleAnswer, PeopleRequest};
use crate::web::session::SessionRecord;
use crate::web::{WebCode, WebError};

/// The answer to a refusal: its code, the field to correct if there is one.
fn people_refused(e: &PeopleError) -> WebError {
    let (status, code, message, field) = match e {
        PeopleError::Advice(code) => (
            StatusCode::CONFLICT,
            *code,
            "déconseillé : relisez le conseil, puis confirmez",
            None,
        ),
        PeopleError::Refused(code) => (code.status(), code.as_str(), code.message(), code.field()),
        PeopleError::Core(e) => match e {
            CoreError::Exists(_) => (StatusCode::CONFLICT, e.code(), "nom déjà pris", None),
            CoreError::NotFound(_) => (
                StatusCode::NOT_FOUND,
                e.code(),
                "personne ou groupe inconnu",
                None,
            ),
            CoreError::Invalid(_) => (
                StatusCode::BAD_REQUEST,
                e.code(),
                "fin dans le futur, ou aucune",
                Some("administration"),
            ),
            CoreError::AuditWrite(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                e.code(),
                "chaîne d'audit indisponible",
                None,
            ),
            e => return WebError::from(broken(e)),
        },
    };
    tracing::info!(event = "people.refused", code, "{e}");
    WebError::refused(status, code, message).about(field)
}

fn access_of(item: CatalogItem) -> PersonAccess {
    PersonAccess {
        protocols: item.accesses.iter().map(|a| a.protocol).collect(),
        valid_until: item
            .accesses
            .iter()
            .map(|a| a.valid_until)
            .max()
            .unwrap_or(0),
        on_request: item.accesses.iter().all(|a| a.window_closed),
        resource: item.resource,
        display_name: item.display_name,
        account: item.account,
    }
}

impl PgWebBackend {
    /// Fills in how many destinations each of `people` may open or ask for.
    async fn count_destinations(&self, people: &mut [PersonItem]) -> Result<(), CoreError> {
        let Some(web) = &self.access else {
            return Ok(());
        };
        let now = unix_now();
        let mut accounts: Vec<BTreeSet<u128>> = Vec::with_capacity(people.len());
        for person in people.iter() {
            let entries = web
                .policies
                .catalog(uuid(&person.id)?, now)
                .map(|(_, entries)| entries)
                .unwrap_or_default();
            accounts.push(entries.into_iter().map(|e| e.account.0).collect());
        }
        let ids: Vec<String> = accounts
            .iter()
            .flatten()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|&a| policy::uuid_of(a).to_string())
            .collect();
        let resources: HashMap<u128, String> = sqlx::query!(
            r#"SELECT id::text AS "id!", resource_id::text AS "resource!" FROM target_account
               WHERE id = ANY($1::text[]::uuid[])"#,
            &ids,
        )
        .fetch_all(self.auth.pool())
        .await?
        .into_iter()
        .map(|r| Ok((policy::id128(uuid(&r.id)?), r.resource)))
        .collect::<Result<_, CoreError>>()?;
        for (person, accounts) in people.iter_mut().zip(&accounts) {
            let distinct: BTreeSet<&String> =
                accounts.iter().filter_map(|a| resources.get(a)).collect();
            person.destinations = u32::try_from(distinct.len()).unwrap_or(u32::MAX);
        }
        Ok(())
    }

    /// `GET /api/v1/admin/users/{id}`.
    async fn person(&self, by: Uuid, id: Uuid) -> Result<PersonDetail, WebError> {
        let page = people::page(self.auth.pool(), id, unix_now())
            .await
            .map_err(|e| people_refused(&e.into()))?;
        let mut accesses: Vec<PersonAccess> = self
            .catalog_of(id, None)
            .await?
            .items
            .into_iter()
            .map(access_of)
            .collect();
        accesses.truncate(MAX_LISTED_ACCESSES);
        let mut person = [page.person];
        self.count_destinations(&mut person)
            .await
            .map_err(|e| WebError::from(broken(&e)))?;
        let [person] = person;
        Ok(PersonDetail {
            person,
            groups: page.groups,
            accesses,
            sign_in: page.sign_in,
            open_logins: page.open_logins,
            last_admin: page.last_admin,
            own: by == id,
            disabled_at: page.disabled_at,
            disabled_reason: page.disabled_reason,
        })
    }

    /// `/api/v1/admin/users…` and `/api/v1/admin/user-groups…`, as the
    /// administrator of `session`.
    pub(super) async fn people_of(
        &self,
        session: &SessionRecord,
        request: PeopleRequest,
    ) -> Result<PeopleAnswer, WebError> {
        let request = self.within_reach(session, request).await?;
        if let PeopleRequest::Page(id) = request {
            let person = self.person(session.user, id).await?;
            return Ok(PeopleAnswer::Person(Box::new(person)));
        }
        let within = session.limit(Permission::PeopleView);
        self.change_people(Admin::Portal(session.user), request, within)
            .await
            .map_err(|e| people_refused(&e))
    }

    /// `request`, if `session` may make it of this person (ADR-0057,
    /// section 4):
    ///
    /// - limited to a group, they only see its members, and whoever they
    ///   invite joins it;
    /// - without the permission to give permissions, they change nobody who
    ///   administers: a new link would be the account of that person.
    async fn within_reach(
        &self,
        session: &SessionRecord,
        mut request: PeopleRequest,
    ) -> Result<PeopleRequest, WebError> {
        let pool = self.auth.pool();
        let failed = |e: CoreError| WebError::from(broken(&e));
        let gives = session.may(Permission::RolesGive);
        let within = session.limit(Permission::PeopleView);
        if let PeopleRequest::Invite(person) = &mut request {
            if !(person.administration.is_empty() || gives) {
                return Err(WebCode::Role.into());
            }
            match within {
                Some(group) if person.groups.iter().all(|g| g == group) => {
                    person.groups = vec![group.to_owned()];
                }
                None if person.groups.is_empty() || session.may(Permission::GroupsChange) => {}
                _ => return Err(WebCode::Role.into()),
            }
            return Ok(request);
        }
        let (user, changes) = match &request {
            PeopleRequest::Page(id) => (*id, false),
            PeopleRequest::Renew(id)
            | PeopleRequest::Disable(id, _)
            | PeopleRequest::Enable(id) => (*id, true),
            _ => return Ok(request),
        };
        if let Some(group) = within
            && !administration::is_member(pool, group, user)
                .await
                .map_err(failed)?
        {
            return Err(people_refused(
                &CoreError::NotFound("personne hors du périmètre".into()).into(),
            ));
        }
        if changes
            && !gives
            && administration::administers(pool, user)
                .await
                .map_err(failed)?
        {
            return Err(people_refused(&PeopleError::Refused(
                PeopleCode::Administrator,
            )));
        }
        Ok(request)
    }

    async fn change_people(
        &self,
        admin: Admin,
        request: PeopleRequest,
        within: Option<&str>,
    ) -> Result<PeopleAnswer, PeopleError> {
        let (pool, now) = (self.auth.pool(), unix_now());
        let factors = self.auth.factors();
        let link = |issued| Ok(PeopleAnswer::Link(issued));
        match request {
            PeopleRequest::List(query) => {
                let (mut people, total) = people::list(pool, &query, within, now).await?;
                self.count_destinations(&mut people).await?;
                let after = u64::from(query.offset) + people.len() as u64;
                return Ok(PeopleAnswer::People(PersonList {
                    truncated: !people.is_empty() && after < total,
                    people,
                    total,
                }));
            }
            // Answered by the caller.
            PeopleRequest::Page(_) => {}
            PeopleRequest::Invite(person) => {
                return link(
                    invitations::invite(pool, admin, &person, self.separation, factors, now)
                        .await?,
                );
            }
            PeopleRequest::Renew(id) => {
                return link(invitations::renew(pool, admin, id, factors, now).await?);
            }
            PeopleRequest::Disable(id, with) => {
                let (reason, mac) = (with.reason.as_deref(), self.auth.name_mac());
                people::disable(pool, admin, id, reason, mac, with.despite_advice).await?;
            }
            PeopleRequest::Enable(id) => {
                // The factors went with the disabling (ADR-0033).
                if people::enable(pool, admin, id).await?.local {
                    return link(invitations::renew(pool, admin, id, factors, now).await?);
                }
            }
            PeopleRequest::Administration(id, change) => {
                administration::change(pool, admin, id, &change, self.separation, now).await?;
            }
            PeopleRequest::Scopes => {
                return Ok(PeopleAnswer::Scopes(administration::scopes(pool).await?));
            }
            PeopleRequest::Groups => {
                return Ok(PeopleAnswer::Groups(groups::list(pool, now).await?));
            }
            PeopleRequest::Group(id) => {
                return Ok(PeopleAnswer::Group(groups::page(pool, id, now).await?));
            }
            PeopleRequest::NewGroup(group) => {
                let id = groups::create(pool, admin, &group.display_name).await?;
                return Ok(PeopleAnswer::Created(Created { id: id.to_string() }));
            }
            PeopleRequest::AddMember(group, user) => {
                groups::add_member(pool, admin, group, user).await?;
            }
            PeopleRequest::RemoveMember(group, user) => {
                groups::remove_member(pool, admin, group, user).await?;
            }
        }
        Ok(PeopleAnswer::Done)
    }

    /// `POST /api/v1/invitation`.
    pub(super) async fn invitation_of(
        &self,
        token: &InvitationToken,
    ) -> Result<InvitationView, WebError> {
        let key = self.auth.factors().key;
        let invited = invitations::open(self.auth.pool(), key, &token.token, unix_now())
            .await
            .map_err(|e| people_refused(&e))?;
        let totp_uri = invited
            .secret
            .provisioning_uri(self.auth.totp_issuer(), &invited.name)
            .map_err(|e| WebError::from(broken(&CoreError::Keys(e.to_string()))))?;
        Ok(InvitationView {
            totp_secret: invited.secret.base32(),
            totp_uri,
            name: invited.name,
            display_name: invited.display_name,
            expires_at: invited.expires_at,
            min_password: u32::try_from(MIN_PASSWORD_CHARS).unwrap_or(u32::MAX),
        })
    }

    /// `POST /api/v1/invitation/accept`: the factors are in place; the
    /// login to open with them.
    pub(super) async fn invitation_accepted(
        &self,
        acceptance: InvitationAcceptance,
        peer: SocketAddr,
    ) -> Result<SessionRequest, WebError> {
        let InvitationAcceptance {
            token,
            password,
            totp,
        } = acceptance;
        let (pool, key) = (self.auth.pool(), self.auth.factors().key);
        let refused = |e: PeopleError| people_refused(&e);
        let chosen = invitations::check(pool, key, &token, &password, &totp, unix_now())
            .await
            .map_err(refused)?;
        let (password, digest) = self
            .auth
            .hash_password(password)
            .await
            .map_err(|e| refused(e.into()))?;
        let username = invitations::accept(pool, key, &token, chosen, &digest, &peer.to_string())
            .await
            .map_err(refused)?;
        Ok(SessionRequest {
            username,
            password,
            totp: Some(totp),
            webauthn: None,
        })
    }
}
