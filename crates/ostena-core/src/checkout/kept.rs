//! The accounts whose secret the vault keeps, for the administration
//! (ADR-0059): a page of them, how they stand, and the order to change
//! their passwords. The database says which there are, the vault says where
//! each stands: only what is shown is asked, but for the counts.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::api::listing::Part;
use ostena_common::api::vault::{
    ChangeOrder, ChangeOutcome, ChangeReport, ChangeResult, MAX_COUNTED, MAX_SEEN, SeenPassword,
    VaultAccount, VaultAccountDetail, VaultAccountList, VaultAccountState, VaultAccountStatus,
    VaultFilter, VaultQuery, VaultSummary,
};
use ostena_tunnel::Uuid;
use ostena_vault_proto::checkout::{
    self as proto, AccountRef, AccountState, AccountStatus, MAX_ACCOUNTS,
};
use ostena_vault_proto::message::{Answer, PeerRequest};

use super::{CheckoutCode, CheckoutError, Checkouts, id_of, refused, seal, user_event};
use crate::audit::Tx;
use crate::error::CoreError;
use crate::store::{i64_of, uuid};

/// How long the counts stand: the dashboard and the page ask for them.
const FRESH: Duration = Duration::from_secs(30);

/// An account of the vault, named.
pub(super) struct Kept {
    pub(super) id: Uuid,
    pub(super) resource: Uuid,
    pub(super) resource_name: String,
    pub(super) display_name: Option<String>,
    pub(super) account: String,
}

/// Where every account stood at some time.
#[derive(Clone)]
pub(super) struct Survey {
    at: Instant,
    total: u64,
    accounts: Arc<Vec<VaultAccount>>,
}

fn state_of(state: &AccountState) -> VaultAccountState {
    VaultAccountState {
        status: match state.status {
            AccountStatus::Absent => VaultAccountStatus::Absent,
            AccountStatus::Altered => VaultAccountStatus::Altered,
            AccountStatus::Ready => VaultAccountStatus::Ready,
            AccountStatus::Rotating => VaultAccountStatus::Rotating,
            AccountStatus::Incident => VaultAccountStatus::Incident,
        },
        certificate: state.certificate,
        rotation: state.rotation,
        changed_at: state.changed_at,
        every_days: state.every_days,
        failures: state.failures,
        shown_for_mins: state.shown_for_mins,
        rotates_at: state.rotates_at,
    }
}

fn outcome_of(outcome: proto::ChangeOutcome) -> ChangeOutcome {
    match outcome {
        proto::ChangeOutcome::Ordered => ChangeOutcome::Ordered,
        proto::ChangeOutcome::Underway => ChangeOutcome::Underway,
        proto::ChangeOutcome::NoRotation => ChangeOutcome::NoRotation,
        proto::ChangeOutcome::Absent => ChangeOutcome::Absent,
        proto::ChangeOutcome::Blocked => ChangeOutcome::Blocked,
    }
}

fn refs(accounts: &[Kept]) -> Vec<AccountRef> {
    accounts
        .iter()
        .map(|k| AccountRef {
            resource: id_of(k.resource),
            account: k.account.clone(),
        })
        .collect()
}

fn named(k: Kept, state: Option<VaultAccountState>) -> VaultAccount {
    VaultAccount {
        id: k.id.to_string(),
        resource: k.resource_name,
        display_name: k.display_name,
        account: k.account,
        state,
    }
}

impl Checkouts {
    /// What the vault says of `accounts`, in the same order.
    pub(super) async fn states(
        &self,
        accounts: &[Kept],
    ) -> Result<Vec<AccountState>, CheckoutError> {
        let mut all = Vec::with_capacity(accounts.len());
        for batch in accounts.chunks(MAX_ACCOUNTS) {
            let accounts = refs(batch);
            match self.ask(PeerRequest::Accounts { accounts }).await? {
                Answer::Accounts { states } if states.len() == batch.len() => all.extend(states),
                _ => return refused(CheckoutCode::VaultUnavailable),
            }
        }
        Ok(all)
    }

    /// The first `limit` accounts of the vault among `only`, by name.
    pub(super) async fn kept_among(
        &self,
        only: &[String],
        limit: usize,
    ) -> Result<Vec<Kept>, CoreError> {
        let kept = self.kept(Some(only), &Part::default(), limit).await?;
        Ok(kept.0)
    }

    /// `limit` accounts of the vault from where `part` starts, among
    /// `only` or all, by name, and how many there are.
    async fn kept(
        &self,
        only: Option<&[String]>,
        part: &Part,
        limit: usize,
    ) -> Result<(Vec<Kept>, u64), CoreError> {
        let rows = sqlx::query!(
            r#"SELECT a.id::text AS "id!", r.id::text AS "resource!", r.name AS resource_name,
                      r.display_name, a.name AS account, count(*) OVER () AS "total!"
                 FROM target_account a JOIN resource r ON r.id = a.resource_id
                WHERE a.secret_source = 'vault' AND a.disabled_at IS NULL
                  AND r.disabled_at IS NULL
                  AND ($1::text[] IS NULL OR a.id = ANY($1::text[]::uuid[]))
                  AND plain_text(concat_ws(' ', r.name, r.display_name, a.name)) LIKE ALL ($3)
                ORDER BY r.name, a.name LIMIT $2 OFFSET $4"#,
            only,
            i64_of(limit as u64),
            &part.patterns(),
            i64::from(part.offset),
        )
        .fetch_all(&self.pool)
        .await?;
        let total = rows
            .first()
            .and_then(|r| u64::try_from(r.total).ok())
            .unwrap_or(0);
        let kept = rows
            .into_iter()
            .map(|r| {
                Ok(Kept {
                    id: uuid(&r.id)?,
                    resource: uuid(&r.resource)?,
                    resource_name: r.resource_name,
                    display_name: r.display_name,
                    account: r.account,
                })
            })
            .collect::<Result<_, CoreError>>()?;
        Ok((kept, total))
    }

    /// `kept` with their states; without an answer of the vault, their
    /// names alone and its code.
    async fn stated(
        &self,
        kept: Vec<Kept>,
    ) -> Result<(Vec<VaultAccount>, Option<String>), CoreError> {
        match self.states(&kept).await {
            Ok(states) => {
                let named = kept
                    .into_iter()
                    .zip(&states)
                    .map(|(k, s)| named(k, Some(state_of(s))));
                Ok((named.collect(), None))
            }
            Err(CheckoutError::Core(e)) => Err(e),
            Err(e) => {
                let named = kept.into_iter().map(|k| named(k, None)).collect();
                Ok((named, e.code().map(str::to_owned)))
            }
        }
    }

    /// Where every account stood, at most [`FRESH`] ago; the code of the
    /// vault if it does not answer.
    async fn survey(&self) -> Result<Result<Survey, String>, CoreError> {
        // Held while the vault answers: one survey at a time.
        let mut last = self.survey.lock().await;
        if let Some(survey) = last.as_ref().filter(|s| s.at.elapsed() < FRESH) {
            return Ok(Ok(survey.clone()));
        }
        let (kept, total) = self.kept(None, &Part::default(), MAX_COUNTED).await?;
        let (accounts, unavailable) = self.stated(kept).await?;
        if let Some(code) = unavailable {
            return Ok(Err(code));
        }
        let survey = Survey {
            at: Instant::now(),
            total,
            accounts: Arc::new(accounts),
        };
        *last = Some(survey.clone());
        Ok(Ok(survey))
    }

    /// The accounts of the vault that `query` asks for, and where they
    /// stand. Without an answer of the vault, their names alone.
    ///
    /// # Errors
    ///
    /// [`CoreError`].
    pub async fn accounts(&self, query: &VaultQuery) -> Result<VaultAccountList, CoreError> {
        let only = if query.filter == VaultFilter::All {
            None
        } else {
            match self.survey().await? {
                Ok(survey) => Some(
                    survey
                        .accounts
                        .iter()
                        .filter(|a| a.standing() == query.filter)
                        .map(|a| a.id.clone())
                        .collect::<Vec<_>>(),
                ),
                Err(code) => {
                    return Ok(VaultAccountList {
                        configured: true,
                        unavailable: Some(code),
                        ..VaultAccountList::default()
                    });
                }
            }
        };
        let limit = query.part.limit as usize;
        let (kept, total) = self.kept(only.as_deref(), &query.part, limit).await?;
        let (accounts, unavailable) = self.stated(kept).await?;
        Ok(VaultAccountList {
            configured: true,
            unavailable,
            truncated: query.part.goes_on(accounts.len(), total),
            accounts,
            total,
        })
    }

    /// How the accounts of the vault stand, counted.
    ///
    /// # Errors
    ///
    /// [`CoreError`].
    pub async fn summary(&self) -> Result<VaultSummary, CoreError> {
        let survey = match self.survey().await? {
            Ok(survey) => survey,
            Err(code) => {
                return Ok(VaultSummary {
                    configured: true,
                    unavailable: Some(code),
                    total: self.kept(None, &Part::default(), 1).await?.1,
                    ..VaultSummary::default()
                });
            }
        };
        let count = |f: &dyn Fn(&VaultAccount) -> bool| {
            survey.accounts.iter().filter(|a| f(a)).count() as u64
        };
        let standing = |filter| count(&|a| a.standing() == filter);
        Ok(VaultSummary {
            configured: true,
            unavailable: None,
            total: survey.total,
            counted: survey.accounts.len() as u64,
            attention: standing(VaultFilter::Attention),
            changing: count(&|a| {
                a.standing() == VaultFilter::All
                    && (a.state.as_ref()).is_some_and(|s| s.status == VaultAccountStatus::Rotating)
            }),
            seen: standing(VaultFilter::Seen),
            manual: standing(VaultFilter::Manual),
        })
    }

    /// The account `id` of the vault, and who saw its password.
    ///
    /// # Errors
    ///
    /// [`CoreError::NotFound`] if the vault does not keep it, [`CoreError`].
    pub async fn account(&self, id: Uuid) -> Result<VaultAccountDetail, CoreError> {
        let kept = self.kept_among(&[id.to_string()], 1).await?;
        let (mut accounts, unavailable) = self.stated(kept).await?;
        let account = accounts
            .pop()
            .ok_or_else(|| CoreError::NotFound(format!("compte {id} au coffre")))?;
        let seen = sqlx::query!(
            r#"SELECT u.display_name AS "person!", c.ended_at AS "shown_at!", c.rotates_at,
                      ARRAY(SELECT w.display_name
                              FROM password_checkout_approval v
                              JOIN app_user w ON w.id = v.approver_id
                             WHERE v.checkout_id = c.id
                             ORDER BY v.approved_at, w.name) AS "approvers!"
                 FROM password_checkout c JOIN app_user u ON u.id = c.user_id
                WHERE c.account_id = $1::text::uuid AND c.state = 'shown'
                  AND c.ended_at IS NOT NULL
                ORDER BY c.ended_at DESC, c.id LIMIT $2"#,
            id.to_string(),
            i64_of(MAX_SEEN as u64),
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|r| SeenPassword {
            person: r.person,
            approvers: r.approvers,
            shown_at: u64::try_from(r.shown_at).unwrap_or(0),
            rotates_at: r.rotates_at.and_then(|at| u64::try_from(at).ok()),
        })
        .collect();
        Ok(VaultAccountDetail {
            account,
            unavailable,
            seen,
        })
    }

    /// Orders, for `by`, to change the passwords of some accounts as soon
    /// as no session uses them. The order is recorded before it leaves.
    ///
    /// # Errors
    ///
    /// [`CheckoutError`]: the vault did not answer, or answered for the
    /// first ones only; asking again does no harm.
    pub async fn change(
        &self,
        by: Uuid,
        order: &ChangeOrder,
    ) -> Result<ChangeReport, CheckoutError> {
        let kept = self
            .kept_among(&order.accounts, order.accounts.len())
            .await?;
        for k in &kept {
            let tx: Tx<'_> = self.pool.begin().await.map_err(CoreError::from)?;
            let event = user_event(EventKind::VaultRotationOrdered, Outcome::Success, by)
                .uuid(field::ACCOUNT_ID, k.id.to_bytes())
                .text(field::RESOURCE, &k.resource_name)
                .text(field::ACCOUNT, &k.account)
                .text(field::REASON, "rotate");
            let appended = seal(tx, event).await?;
            self.recorder.critical(&[appended]);
        }
        let mut done = Vec::with_capacity(kept.len());
        for batch in kept.chunks(MAX_ACCOUNTS) {
            let accounts = refs(batch);
            match self.ask(PeerRequest::Change { accounts }).await? {
                Answer::Changes { outcomes } if outcomes.len() == batch.len() => {
                    done.extend(batch.iter().map(|k| k.id.to_string()).zip(outcomes));
                }
                _ => return refused(CheckoutCode::VaultUnavailable),
            }
        }
        // What was counted is no longer so.
        *self.survey.lock().await = None;
        Ok(ChangeReport {
            results: order
                .accounts
                .iter()
                .map(|id| ChangeResult {
                    id: id.clone(),
                    outcome: done
                        .iter()
                        .find(|(kept, _)| kept == id)
                        .map_or(ChangeOutcome::Absent, |(_, o)| outcome_of(*o)),
                })
                .collect(),
        })
    }
}
