//! The administration of the people and the links of the invitations
//! (ADR-0052): from the routes to the store.

use ostena_common::api::administration::{AdministrationChange, ScopeChoices};
use ostena_common::api::listing::Part;
use ostena_common::api::people::{
    Disabling, InvitationAcceptance, InvitationLink, InvitationToken, MemberChange, NewPerson,
    NewUserGroup, PeopleQuery, PersonAccessList, PersonDetail, PersonList, UserGroupDetail,
    UserGroupList, UserGroupsQuery,
};
use ostena_common::api::portal::Created;
use ostena_common::api::web::WireError;
use ostena_common::secret::SecretString;
use ostena_tunnel::Uuid;

use super::routes::PeopleRoute;
use super::session::{self, WebBackend};
use super::{
    Bytes, Context, Full, Response, StatusCode, WebCode, WebError, empty, json, source_of,
    with_cookie,
};
use crate::people::invitations::Issued;

/// What an administrator asks about the people, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeopleRequest {
    /// Those that match.
    List(PeopleQuery),
    /// One of them.
    Page(Uuid),
    /// Where they may go.
    Accesses(Uuid, Part),
    /// A new account.
    Invite(NewPerson),
    /// A new link.
    Renew(Uuid),
    /// No more login.
    Disable(Uuid, Disabling),
    /// Logins again.
    Enable(Uuid),
    /// All that the person may administer.
    Administration(Uuid, AdministrationChange),
    /// What may limit it.
    Scopes,
    /// The groups that match.
    Groups(UserGroupsQuery),
    /// One of them, and some of its members.
    Group(Uuid, Part),
    /// A new group.
    NewGroup(NewUserGroup),
    /// Into the group.
    AddMember(Uuid, Uuid),
    /// Out of the group.
    RemoveMember(Uuid, Uuid),
}

/// What the store answers. No `Debug`: a link gives an account.
pub enum PeopleAnswer {
    /// The list of the people.
    People(PersonList),
    /// The page of a person.
    Person(Box<PersonDetail>),
    /// Where a person may go.
    Accesses(PersonAccessList),
    /// A link to hand over.
    Link(Issued),
    /// What may limit an administration.
    Scopes(ScopeChoices),
    /// The groups.
    Groups(UserGroupList),
    /// The page of a group.
    Group(UserGroupDetail),
    /// What was created.
    Created(Created),
    /// Done, nothing to say.
    Done,
}

/// The request of `route`, parsed.
fn parse<B>(
    route: PeopleRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<PeopleRequest, WebError> {
    let bad = |e: WireError| WebError::body(&e);
    let query = c.query.as_deref();
    let part = || Part::parse(query, []).map(|(part, [])| part).map_err(bad);
    let id = || c.params.id.ok_or_else(|| WebError::from(WebCode::NotFound));
    let member = || {
        let change = MemberChange::parse(body).map_err(bad)?;
        Uuid::parse(&change.user).ok_or_else(|| WebError::from(WebCode::NotFound))
    };
    Ok(match route {
        PeopleRoute::List => PeopleRequest::List(PeopleQuery::parse(query).map_err(bad)?),
        PeopleRoute::Page => PeopleRequest::Page(id()?),
        PeopleRoute::Accesses => PeopleRequest::Accesses(id()?, part()?),
        PeopleRoute::Invite => PeopleRequest::Invite(NewPerson::parse(body).map_err(bad)?),
        PeopleRoute::Renew => PeopleRequest::Renew(id()?),
        PeopleRoute::Disable => PeopleRequest::Disable(id()?, Disabling::parse(body).map_err(bad)?),
        PeopleRoute::Enable => PeopleRequest::Enable(id()?),
        PeopleRoute::Administration => {
            PeopleRequest::Administration(id()?, AdministrationChange::parse(body).map_err(bad)?)
        }
        PeopleRoute::Scopes => PeopleRequest::Scopes,
        PeopleRoute::Groups => PeopleRequest::Groups(UserGroupsQuery::parse(query).map_err(bad)?),
        PeopleRoute::Group => PeopleRequest::Group(id()?, part()?),
        PeopleRoute::NewGroup => PeopleRequest::NewGroup(NewUserGroup::parse(body).map_err(bad)?),
        PeopleRoute::AddMember => PeopleRequest::AddMember(id()?, member()?),
        PeopleRoute::RemoveMember => PeopleRequest::RemoveMember(id()?, member()?),
    })
}

/// The address of the link: the token is in the fragment, which a browser
/// never sends.
fn link(origin: &str, token: &SecretString) -> SecretString {
    // SECRET-EXPOSURE: written into the link, itself a secret shown once.
    #[expect(clippy::disallowed_methods)]
    let link = format!("{origin}/#invitation/{}", token.expose_secret());
    SecretString::from(link)
}

/// `/api/v1/admin/users…` and `/api/v1/admin/user-groups…`: `200` with what
/// was read, `201` with what was created, `204` for the rest.
pub(super) async fn respond<B: WebBackend>(
    route: PeopleRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let request = parse(route, c, body)?;
    let answer = c.shared.backend.people(c.session()?, request).await?;
    Ok(match answer {
        PeopleAnswer::People(list) => json(StatusCode::OK, &list),
        PeopleAnswer::Person(person) => json(StatusCode::OK, &person),
        PeopleAnswer::Accesses(list) => json(StatusCode::OK, &list),
        PeopleAnswer::Scopes(choices) => json(StatusCode::OK, &choices),
        PeopleAnswer::Groups(list) => json(StatusCode::OK, &list),
        PeopleAnswer::Group(group) => json(StatusCode::OK, &group),
        PeopleAnswer::Created(created) => json(StatusCode::CREATED, &created),
        PeopleAnswer::Link(issued) => json(
            StatusCode::CREATED,
            &InvitationLink {
                id: issued.user.to_string(),
                link: link(&c.shared.settings.origin, &issued.token),
                expires_at: issued.expires_at,
            },
        ),
        PeopleAnswer::Done => empty(StatusCode::NO_CONTENT),
    })
}

/// `POST /api/v1/invitation`: counted with the attempts of login.
pub(super) async fn invitation<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    c.admit()?;
    let token = InvitationToken::parse(body).map_err(|e| WebError::body(&e))?;
    let view = c.shared.backend.invitation(token).await?;
    Ok(json(StatusCode::OK, &view))
}

/// `POST /api/v1/invitation/accept`: the account has its factors, and the
/// person is logged in with them.
pub(super) async fn accept<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    c.admit()?;
    let acceptance = InvitationAcceptance::parse(body).map_err(|e| WebError::body(&e))?;
    let (cookie, digest) = session::new_cookie()?;
    let settings = &c.shared.settings;
    let record = c
        .shared
        .backend
        .accept_invitation(
            acceptance,
            digest,
            source_of(c.peer.ip()),
            settings.session_secs,
            c.peer,
        )
        .await?;
    let response = json(StatusCode::OK, &record.info(settings.idle_secs));
    Ok(with_cookie(response, &session::set_cookie(&cookie)))
}
