//! The review of the rights in the PostgreSQL store (ADR-0040, section 10):
//! the portal side of [`crate::review`].

use hyper::StatusCode;
use ostena_common::api::portal::Created;
use ostena_common::api::review::{
    NewReview, ReviewDecision, ReviewList, ReviewedRights, RightRef, SuspendedRights,
};
use ostena_tunnel::Uuid;

use super::{PgWebBackend, broken};
use crate::error::CoreError;
use crate::inventory::Admin;
use crate::review::{self, Choices, Held, ReviewCode, ReviewError, Scope};
use crate::store::{unix_now, uuid};
use crate::web::WebError;
use crate::web::session::SessionRecord;

/// The answer to a refusal: its stable code and message; a failure of the
/// store is `503`.
fn review_refused(e: &ReviewError) -> WebError {
    match e {
        ReviewError::Refused(code) => {
            tracing::info!(event = "review.refused", code = code.as_str());
            WebError::refused(code.status(), code.as_str(), code.message())
        }
        ReviewError::Core(CoreError::Invalid(message)) => {
            WebError::refused(StatusCode::BAD_REQUEST, "CORE-E012", message.clone())
        }
        ReviewError::Core(e) => WebError::from(broken(e)),
    }
}

/// The right `right` names; its UUIDs were checked by the parser.
fn held(right: &RightRef) -> Result<Held, WebError> {
    let id = |text: &str| {
        uuid(text).map_err(|_| review_refused(&ReviewError::Refused(ReviewCode::UnknownRight)))
    };
    Ok(Held {
        user: id(&right.user_id)?,
        source: id(&right.right)?,
    })
}

impl PgWebBackend {
    /// `GET /api/v1/reviews` and `GET /api/v1/admin/reviews`.
    pub(super) async fn review_list(
        &self,
        session: &SessionRecord,
        all: bool,
    ) -> Result<ReviewList, WebError> {
        let pool = self.auth.pool();
        let reviews = if all {
            review::all(pool).await
        } else {
            review::of_reviewer(pool, session.user, unix_now()).await
        };
        Ok(ReviewList {
            reviews: reviews.map_err(|e| WebError::from(broken(&e)))?,
        })
    }

    /// `GET /api/v1/reviews/{id}/rights`.
    pub(super) async fn rights_to_review(
        &self,
        session: &SessionRecord,
        id: Uuid,
        after: Option<(Uuid, Uuid)>,
    ) -> Result<ReviewedRights, WebError> {
        let after = after.map(|(user, source)| Held { user, source });
        review::reviewed_rights(self.auth.pool(), session.user, id, after, unix_now())
            .await
            .map_err(|e| review_refused(&e))
    }

    /// `POST /api/v1/reviews/{id}/confirm` and `…/withdraw`.
    pub(super) async fn decide_rights(
        &self,
        session: &SessionRecord,
        id: Uuid,
        confirm: bool,
        decision: ReviewDecision,
    ) -> Result<(), WebError> {
        let rights = decision
            .rights
            .iter()
            .map(held)
            .collect::<Result<Vec<_>, _>>()?;
        let pool = self.auth.pool();
        let result = if confirm {
            review::confirm(pool, session.user, id, &rights, unix_now()).await
        } else {
            review::withdraw(pool, session.user, id, &rights, unix_now()).await
        };
        result.map_err(|e| review_refused(&e))
    }

    /// `POST /api/v1/admin/reviews`.
    pub(super) async fn open_campaign(
        &self,
        session: &SessionRecord,
        new: NewReview,
    ) -> Result<Created, WebError> {
        let scope = match (&new.account_group, &new.user_group) {
            (Some(g), _) => Scope::AccountGroup(g),
            (None, Some(g)) => Scope::UserGroup(g),
            (None, None) => Scope::Everything,
        };
        let (pool, admin) = (self.auth.pool(), Admin::Portal(session.user));
        let (days, reviewers, now) = (new.duration_days, &new.reviewers, unix_now());
        let choices = Choices {
            despite_advice: new.despite_advice,
            keep_unanswered: new.keep_unanswered,
        };
        let opened = review::open_chosen(pool, admin, scope, days, (reviewers, choices), now)
            .await
            .map_err(|e| review_refused(&e))?;
        Ok(Created {
            id: opened.id.to_string(),
        })
    }

    /// `POST /api/v1/admin/reviews/{id}/extend` and `…/cancel`.
    pub(super) async fn change_campaign(
        &self,
        session: &SessionRecord,
        id: Uuid,
        days: Option<u32>,
    ) -> Result<(), WebError> {
        let (pool, admin) = (self.auth.pool(), Admin::Portal(session.user));
        match days {
            Some(days) => review::extend(pool, admin, id, days, unix_now())
                .await
                .map(|_| ()),
            None => review::cancel(pool, admin, id, unix_now()).await,
        }
        .map_err(|e| review_refused(&e))
    }

    /// `GET /api/v1/admin/suspended-rights`.
    pub(super) async fn suspended_list(&self) -> Result<SuspendedRights, WebError> {
        review::suspended_rights(self.auth.pool(), self.suspend_after_days)
            .await
            .map_err(|e| WebError::from(broken(&e)))
    }

    /// `POST /api/v1/admin/suspended-rights/restore`.
    pub(super) async fn give_back(
        &self,
        session: &SessionRecord,
        right: RightRef,
    ) -> Result<(), WebError> {
        let admin = Admin::Portal(session.user);
        review::restore(self.auth.pool(), admin, held(&right)?, unix_now())
            .await
            .map_err(|e| review_refused(&e))
    }
}
