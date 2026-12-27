//! The data the core holds on a person (right of access, GDPR art. 15;
//! plan M3, R6): `ostena audit user-export`, for a user of the audit role.
//!
//! One JSON document, built in a read-only snapshot of the database:
//!
//! - the account: names, source, state, dates; the presence of a password,
//!   of a TOTP secret and of `WebAuthn` keys, never a secret nor a hash;
//! - roles, groups, rights and the rules that name the person or one of
//!   their groups, access requests; the roles, memberships and disablings
//!   that ended, as long as the history of the rights keeps them (ADR-0040);
//! - the review of these rights (ADR-0040, section 10): what each campaign
//!   decided, not who decided (their records name an identifier, as every
//!   record does), the rights suspended or flagged, the day
//!   each was last used; of the reviews the person made, how many rights
//!   they confirmed and withdrew, never whose;
//! - the emergency accesses they opened (ADR-0039), with what the review
//!   said, not who made it; of those they reviewed, their words and the
//!   identifier only;
//! - login sessions, access sessions, and the recordings of these sessions
//!   with their seal (SHA-256 and size of the stored file: of the
//!   encrypted file when it is encrypted, ADR-0035, so that `sha256sum`
//!   checks it without any key), never their content;
//! - the events of the audit chain that concern the person, each as its
//!   OCSF event (the format of the SIEM export, ADR-0012): the person is
//!   the actor, or one of its UUID fields names the person, one of their
//!   login sessions or one of their access sessions.
//!
//! The chain may have lost its oldest records with their epoch (plan M3,
//! R4): the document states the first and last positions read and whether
//! earlier ones are gone, without depending on how they went. The rows
//! purged by the retention (ADR-0033) are absent the same way. An erased
//! account has no name any more: it is unknown here, and a new account of
//! the same name is another person.
//!
//! The document is built in memory, at most `max` bytes: a person with a
//! long history is exported in ranges (`since`).

use std::collections::HashSet;
use std::io::{self, Write};

use ostena_audit::Record;
use ostena_audit::siem::ocsf;
use ostena_tunnel::Uuid;
use serde::Serialize;
use sqlx::{PgConnection, PgPool};

use crate::audit::PAGE;
use crate::audit_names::Texts;
use crate::error::CoreError;
use crate::store::{i64_of, unix_now, uuid};

/// Version of the document, in its field `format`.
pub const FORMAT: &str = "ostena-user-export/1";

/// What [`build`] found.
#[derive(Debug)]
pub enum Built {
    /// No account of that name.
    Unknown,
    /// The document would be larger than the limit.
    TooLarge,
    /// The document.
    Done(UserExport),
}

/// A built document and what the audit chain records of it.
#[derive(Debug)]
pub struct UserExport {
    /// The JSON document.
    pub document: Vec<u8>,
    /// The person.
    pub user: Uuid,
    /// SHA-256 of [`Self::document`].
    pub sha256: [u8; 32],
    /// Events of the person in the document.
    pub events: u64,
    /// First and last positions of the chain read, if any record was.
    pub range: Option<(u64, u64)>,
}

#[derive(Serialize)]
struct Person {
    id: String,
    name: String,
    display_name: String,
    state: String,
    source: String,
    external_id: Option<String>,
    directory_dn: Option<String>,
    directory_disabled: bool,
    synced_at: Option<i64>,
    created_at: i64,
    disabled_at: Option<i64>,
    /// What the administrator wrote then (ADR-0052).
    disabled_reason: Option<String>,
    /// What their provider said through SCIM (ADR-0040, section 9).
    scim_user_name: Option<String>,
    scim_departed_at: Option<i64>,
    scim_deleted_at: Option<i64>,
}

#[derive(Serialize, Default)]
struct Credentials {
    password: bool,
    password_changed_at: Option<i64>,
    /// `none`, `pending` or `enrolled`.
    totp: &'static str,
    totp_algorithm: Option<String>,
    totp_enrolled_at: Option<i64>,
    failed_attempts: i32,
    locked_until: Option<i64>,
    last_success_at: Option<i64>,
    /// The link to choose new factors (ADR-0052), if one is open.
    invited_at: Option<i64>,
    invited_by: Option<String>,
    invitation_expires_at: Option<i64>,
}

#[derive(Serialize)]
struct WebAuthnKey {
    id: String,
    name: String,
    algorithm: i32,
    created_at: i64,
    last_used_at: Option<i64>,
    disabled_at: Option<i64>,
}

#[derive(Serialize)]
struct RoleItem {
    role: String,
    granted_at: i64,
    granted_by: String,
    /// These permissions of the role alone; absent: the whole role
    /// (ADR-0057).
    #[serde(skip_serializing_if = "Option::is_none")]
    permissions: Option<Vec<String>>,
    /// Its end, Unix seconds; absent: none.
    #[serde(skip_serializing_if = "Option::is_none")]
    valid_until: Option<i64>,
}

#[derive(Serialize)]
struct GroupItem {
    name: String,
    source: String,
    added_at: i64,
}

/// A role, a membership or a disabling that ended (ADR-0040).
#[derive(Serialize)]
struct PastItem {
    /// `user_role`, `user_group_member`, `user_disabled` or
    /// `right_suspended`.
    kind: String,
    /// The role, the name of the group, or the right suspended.
    name: Option<String>,
    started_at: i64,
    ended_at: i64,
}

#[derive(Serialize)]
struct RightItem {
    id: String,
    resource: String,
    account: String,
    protocol: String,
    functions: Vec<String>,
    valid_from: i64,
    valid_until: i64,
    max_session_secs: i32,
    max_file_mib: Option<i32>,
    created_by: String,
    created_at: i64,
    revoked_at: Option<i64>,
    revoked_by: Option<String>,
}

#[derive(Serialize)]
struct RuleItem {
    id: String,
    /// The group of the person the rule names, or none: the person.
    user_group: Option<String>,
    resource: Option<String>,
    account: Option<String>,
    account_group: Option<String>,
    protocols: Vec<String>,
    effect: String,
    functions: Vec<String>,
    max_session_secs: Option<i32>,
    max_file_mib: Option<i32>,
    valid_from: i64,
    valid_until: Option<i64>,
    created_by: String,
    created_at: i64,
    revoked_at: Option<i64>,
    revoked_by: Option<String>,
}

#[derive(Serialize)]
struct RequestItem {
    id: String,
    resource: String,
    account: String,
    protocol: String,
    functions: Vec<String>,
    starts_at: Option<i64>,
    duration_secs: i32,
    reason: String,
    basis: String,
    state: String,
    created_at: i64,
    expires_at: i64,
    decided_at: Option<i64>,
    decision_reason: Option<String>,
    ended_at: Option<i64>,
    ticket: Option<String>,
    approvals_required: i16,
    approvals: Vec<ApprovalItem>,
}

/// One approval of a request of the person (ADR-0039).
#[derive(Serialize)]
struct ApprovalItem {
    approved_at: i64,
    reason: Option<String>,
}

/// An approval or a denial by the person, of a request of someone else:
/// their words, and the identifier of the request only.
#[derive(Serialize)]
struct DecisionItem {
    access_request: String,
    decision: String,
    decided_at: i64,
    reason: Option<String>,
}

#[derive(Serialize)]
struct LoginItem {
    id: String,
    channel: String,
    started_at: i64,
    expires_at: i64,
    revoked_at: Option<i64>,
    revoked_by: Option<String>,
    revocation_reason: Option<String>,
}

#[derive(Serialize)]
struct SessionItem {
    id: String,
    login_session: String,
    resource: String,
    account: String,
    protocol: String,
    channel: String,
    opened_at: i64,
    closed_at: Option<i64>,
    close_reason: Option<String>,
    bytes_to_target: Option<i64>,
    bytes_from_target: Option<i64>,
    litigation_hold: bool,
}

#[derive(Serialize)]
struct RecordingItem {
    access_session: String,
    format: String,
    state: String,
    started_at: i64,
    sealed_at: Option<i64>,
    /// Of the stored file, encrypted or not (ADR-0035).
    sha256: Option<String>,
    size: Option<i64>,
    end_reason: Option<String>,
    code: Option<String>,
    encrypted: bool,
    recording_kid: Option<String>,
    /// The wrapped key was destroyed: the file can no longer be read.
    key_destroyed_at: Option<i64>,
    purged_at: Option<i64>,
}

/// Everything but the events, in the order of the document.
#[derive(Serialize)]
struct Header<'a> {
    format: &'static str,
    generated_at: u64,
    person: &'a Person,
    credentials: &'a Credentials,
    webauthn_keys: &'a [WebAuthnKey],
    roles: &'a [RoleItem],
    user_groups: &'a [GroupItem],
    past: &'a [PastItem],
    rights: &'a [RightItem],
    rules: &'a [RuleItem],
    access_requests: &'a [RequestItem],
    request_decisions: &'a [DecisionItem],
    #[serde(flatten)]
    reviews: &'a Reviews,
    #[serde(flatten)]
    emergencies: &'a Emergencies,
    login_sessions: &'a [LoginItem],
    access_sessions: &'a [SessionItem],
    recordings: &'a [RecordingItem],
}

/// A right of the person in a campaign of review.
#[derive(Serialize)]
struct ReviewItem {
    campaign: String,
    /// The rule or the right.
    right: String,
    opened_at: i64,
    deadline_at: i64,
    decision: Option<String>,
    decided_at: Option<i64>,
}

/// What is kept of a right in force: its last uses, its suspension.
#[derive(Serialize)]
struct RightUseItem {
    /// The rule or the right.
    right: String,
    /// The days, as Unix seconds of their start.
    last_used_at: Option<i64>,
    kept_at: Option<i64>,
    flagged_at: Option<i64>,
    suspended_at: Option<i64>,
    /// `review`, `expiry` or `dormant`.
    suspended_for: Option<String>,
}

/// What the person decided in a campaign, about others.
#[derive(Serialize)]
struct ReviewerItem {
    campaign: String,
    confirmed: i64,
    withdrawn: i64,
    first_at: i64,
    last_at: i64,
}

/// The review of the rights, in the document.
#[derive(Serialize)]
struct Reviews {
    #[serde(rename = "rights_use")]
    used: Vec<RightUseItem>,
    /// Of the rights of the person.
    #[serde(rename = "rights_reviews")]
    about: Vec<ReviewItem>,
    /// By the person.
    #[serde(rename = "rights_reviewed")]
    made: Vec<ReviewerItem>,
}

/// An emergency access of the person (ADR-0039, section 11).
#[derive(Serialize)]
struct EmergencyItem {
    id: String,
    resource: String,
    account: String,
    protocol: String,
    /// The rule that allowed it.
    rule: String,
    reason: String,
    ticket: Option<String>,
    ticket_check: String,
    opened_at: i64,
    valid_until: i64,
    ended_at: Option<i64>,
    review_due_at: i64,
    reviewed_at: Option<i64>,
    verdict: Option<String>,
    review_note: Option<String>,
}

/// A review by the person of an emergency access of someone else.
#[derive(Serialize)]
struct EmergencyReviewItem {
    emergency_access: String,
    reviewed_at: i64,
    verdict: String,
    review_note: String,
}

/// The emergency accesses, in the document.
#[derive(Serialize)]
struct Emergencies {
    #[serde(rename = "emergency_accesses")]
    opened: Vec<EmergencyItem>,
    #[serde(rename = "emergency_reviews")]
    reviewed: Vec<EmergencyReviewItem>,
}

/// What the document says of the chain, after its events.
#[derive(Serialize)]
struct ChainPart {
    chain_id: Option<String>,
    first_seq: Option<u64>,
    last_seq: Option<u64>,
    /// The chain no longer holds its first records (an epoch removed).
    earlier_records_removed: bool,
    since: Option<u64>,
    event_count: u64,
}

/// A buffer that refuses to grow beyond `max` bytes.
struct Capped {
    buf: Vec<u8>,
    max: usize,
    over: bool,
}

impl Write for Capped {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max {
            self.over = true;
            return Err(io::Error::other("document trop grand"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Whether `record` concerns the person: they are its actor, or one of its
/// UUID fields names them, one of their login sessions or one of their
/// access sessions.
pub fn concerns<S: std::hash::BuildHasher>(
    record: &Record,
    user: &Uuid,
    ids: &HashSet<[u8; 16], S>,
) -> bool {
    use ostena_audit::{ActorKind, Value};
    if record.actor_kind == ActorKind::User && record.actor == user.to_string() {
        return true;
    }
    record.fields.iter().any(|f| match &f.value {
        Value::Uuid(u) => ids.contains(u),
        _ => false,
    })
}

fn hex(bytes: &[u8]) -> String {
    crate::name_mac::hex(bytes)
}

fn written(e: &io::Error, out: &Capped) -> Option<CoreError> {
    (!out.over).then(|| CoreError::Invalid(format!("export d'une personne : {e}")))
}

/// Builds the document of the person `name`, at most `max` bytes, with the
/// events recorded from `since` (Unix seconds) if given.
///
/// # Errors
///
/// [`CoreError::Database`], [`CoreError::AuditChain`] for a record that
/// does not decode.
#[allow(clippy::too_many_lines, reason = "one transaction, read in order")]
pub async fn build(
    pool: &PgPool,
    name: &str,
    since: Option<u64>,
    max: usize,
) -> Result<Built, CoreError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let Some(person) = person(&mut tx, name).await? else {
        return Ok(Built::Unknown);
    };
    let user = uuid(&person.id)?;
    let id = person.id.as_str();

    let (credentials, webauthn_keys, held_roles, user_groups) = account(&mut tx, id).await?;
    let past = past(&mut tx, id).await?;
    let (rights, rules, access_requests) = access(&mut tx, id).await?;
    let request_decisions = decisions(&mut tx, id).await?;
    let reviews = reviews(&mut tx, id).await?;
    let emergencies = emergencies(&mut tx, id).await?;
    let (login_sessions, access_sessions, recordings) = sessions(&mut tx, id).await?;
    // The UUIDs that point at the person in the chain.
    let mut ids: HashSet<[u8; 16]> = HashSet::new();
    ids.insert(user.to_bytes());
    for text in login_sessions
        .iter()
        .map(|l| l.id.as_str())
        .chain(access_sessions.iter().map(|s| s.id.as_str()))
    {
        ids.insert(uuid(text)?.to_bytes());
    }

    let mut out = Capped {
        buf: Vec::with_capacity(64 * 1024),
        max,
        over: false,
    };
    let header = Header {
        format: FORMAT,
        generated_at: unix_now(),
        person: &person,
        credentials: &credentials,
        webauthn_keys: &webauthn_keys,
        roles: &held_roles,
        user_groups: &user_groups,
        past: &past,
        rights: &rights,
        rules: &rules,
        access_requests: &access_requests,
        request_decisions: &request_decisions,
        reviews: &reviews,
        emergencies: &emergencies,
        login_sessions: &login_sessions,
        access_sessions: &access_sessions,
        recordings: &recordings,
    };
    // The header object, left open for the events.
    let mut head = match serde_json::to_vec(&header) {
        Ok(h) => h,
        Err(e) => return Err(CoreError::Invalid(format!("export d'une personne : {e}"))),
    };
    head.pop();
    let opened = out
        .write_all(&head)
        .and_then(|()| out.write_all(b",\"events\":["));
    if let Err(e) = opened {
        return written(&e, &out).map_or(Ok(Built::TooLarge), Err);
    }

    let bounds =
        sqlx::query!(r#"SELECT min(seq) AS first_seq, max(seq) AS last_seq FROM audit_record"#)
            .fetch_one(&mut *tx)
            .await?;
    let Some((chain_id, events)) = write_events(&mut tx, &user, &ids, since, &mut out).await?
    else {
        return Ok(Built::TooLarge);
    };
    tx.commit().await?;

    let first = bounds.first_seq.and_then(|s| u64::try_from(s).ok());
    let last = bounds.last_seq.and_then(|s| u64::try_from(s).ok());
    let tail = ChainPart {
        chain_id: chain_id.map(|c| c.to_string()),
        first_seq: first,
        last_seq: last,
        earlier_records_removed: first.is_some_and(|f| f > 1),
        since,
        event_count: events,
    };
    let tail = match serde_json::to_vec(&tail) {
        Ok(t) => t,
        Err(e) => return Err(CoreError::Invalid(format!("export d'une personne : {e}"))),
    };
    // `],"chain":{…}}`
    let closed = out
        .write_all(b"],\"chain\":")
        .and_then(|()| out.write_all(&tail))
        .and_then(|()| out.write_all(b"}\n"));
    if let Err(e) = closed {
        return written(&e, &out).map_or(Ok(Built::TooLarge), Err);
    }
    let document = out.buf;
    let sha256 = ostena_crypto::sha256::digest(&document);
    Ok(Built::Done(UserExport {
        document,
        user,
        sha256,
        events,
        range: first.zip(last),
    }))
}

/// The account of `name`, if any.
async fn person(conn: &mut PgConnection, name: &str) -> Result<Option<Person>, CoreError> {
    let Some(p) = sqlx::query!(
        r#"SELECT id::text AS "id!", name, display_name, state, source, external_id,
                  directory_dn, directory_disabled, synced_at,
                  extract(epoch FROM created_at)::bigint AS "created_at!",
                  extract(epoch FROM disabled_at)::bigint AS disabled_at, disabled_reason,
                  s.user_name AS "scim_user_name?", s.departed_at, s.deleted_at
           FROM app_user LEFT JOIN scim_user s ON s.user_id = id
           WHERE name = $1 AND erased_at IS NULL"#,
        name,
    )
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(Person {
        id: p.id,
        name: p.name,
        display_name: p.display_name,
        state: p.state,
        source: p.source,
        external_id: p.external_id,
        directory_dn: p.directory_dn,
        directory_disabled: p.directory_disabled,
        synced_at: p.synced_at,
        created_at: p.created_at,
        disabled_at: p.disabled_at,
        disabled_reason: p.disabled_reason,
        scim_user_name: p.scim_user_name,
        scim_departed_at: p.departed_at,
        scim_deleted_at: p.deleted_at,
    }))
}

/// Writes the events of the chain that concern the person to `out`, comma
/// separated; `None` when the document grows beyond its limit. Returns the
/// chain and the number of events.
async fn write_events(
    conn: &mut PgConnection,
    user: &Uuid,
    ids: &HashSet<[u8; 16]>,
    since: Option<u64>,
    out: &mut Capped,
) -> Result<Option<(Option<ostena_audit::ChainId>, u64)>, CoreError> {
    let version = env!("CARGO_PKG_VERSION");
    let since_ts = since.map(i64_of);
    let mut chain_id = None;
    let mut events = 0u64;
    let mut after = 0i64;
    loop {
        let page = sqlx::query!(
            r#"SELECT seq, body FROM audit_record
               WHERE seq > $1
                 AND ($3::bigint IS NULL OR recorded_at >= to_timestamp($3::bigint))
               ORDER BY seq LIMIT $2"#,
            after,
            PAGE,
            since_ts,
        )
        .fetch_all(&mut *conn)
        .await?;
        if page.is_empty() {
            break;
        }
        let mut records = Vec::new();
        for row in page {
            after = row.seq;
            let record = Record::decode(&row.body).map_err(|e| {
                CoreError::AuditChain(format!("enregistrement n° {} illisible : {e}", row.seq))
            })?;
            chain_id.get_or_insert(record.chain_id);
            if concerns(&record, user, ids) {
                records.push(record);
            }
        }
        // The person reads names, not references (ADR-0036).
        let texts = Texts::of(conn, &records).await?;
        for record in records {
            let json = ocsf(&texts.resolve(&record), version);
            let wrote = if events > 0 {
                out.write_all(b",")
            } else {
                Ok(())
            }
            .and_then(|()| out.write_all(json.as_bytes()));
            if let Err(e) = wrote {
                return written(&e, out).map_or(Ok(None), Err);
            }
            events += 1;
        }
    }
    Ok(Some((chain_id, events)))
}

/// The account: credentials (never a secret), `WebAuthn` keys, roles and
/// groups.
async fn account(
    conn: &mut PgConnection,
    id: &str,
) -> Result<(Credentials, Vec<WebAuthnKey>, Vec<RoleItem>, Vec<GroupItem>), CoreError> {
    let invitation = sqlx::query!(
        r#"SELECT extract(epoch FROM created_at)::bigint AS "created_at!", created_by, expires_at
           FROM user_invitation WHERE user_id = $1::text::uuid"#,
        id,
    )
    .fetch_optional(&mut *conn)
    .await?;
    let mut credentials = sqlx::query!(
        r#"SELECT password_hash IS NOT NULL AS "password!",
                  extract(epoch FROM password_changed_at)::bigint AS password_changed_at,
                  totp_secret IS NOT NULL AS "totp!", totp_pending, totp_algorithm,
                  extract(epoch FROM totp_enrolled_at)::bigint AS totp_enrolled_at,
                  failed_attempts, locked_until,
                  extract(epoch FROM last_success_at)::bigint AS last_success_at
           FROM user_credential WHERE user_id = $1::text::uuid"#,
        id,
    )
    .fetch_optional(&mut *conn)
    .await?
    .map_or_else(
        || Credentials {
            totp: "none",
            ..Credentials::default()
        },
        |c| Credentials {
            password: c.password,
            password_changed_at: c.password_changed_at,
            totp: match (c.totp, c.totp_pending) {
                (false, _) => "none",
                (true, true) => "pending",
                (true, false) => "enrolled",
            },
            totp_algorithm: c.totp_algorithm,
            totp_enrolled_at: c.totp_enrolled_at,
            failed_attempts: c.failed_attempts,
            locked_until: c.locked_until,
            last_success_at: c.last_success_at,
            ..Credentials::default()
        },
    );
    if let Some(i) = invitation {
        credentials.invited_at = Some(i.created_at);
        credentials.invited_by = Some(i.created_by);
        credentials.invitation_expires_at = Some(i.expires_at);
    }

    let webauthn_keys: Vec<WebAuthnKey> = sqlx::query!(
        r#"SELECT id::text AS "id!", name, algorithm,
                  extract(epoch FROM created_at)::bigint AS "created_at!",
                  extract(epoch FROM last_used_at)::bigint AS last_used_at,
                  extract(epoch FROM disabled_at)::bigint AS disabled_at
           FROM webauthn_credential WHERE user_id = $1::text::uuid ORDER BY created_at, id"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| WebAuthnKey {
        id: r.id,
        name: r.name,
        algorithm: r.algorithm,
        created_at: r.created_at,
        last_used_at: r.last_used_at,
        disabled_at: r.disabled_at,
    })
    .collect();

    let held_roles: Vec<RoleItem> = sqlx::query!(
        r#"SELECT role, extract(epoch FROM granted_at)::bigint AS "granted_at!", granted_by,
                  permissions, valid_until
           FROM user_role WHERE user_id = $1::text::uuid ORDER BY role"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| RoleItem {
        role: r.role,
        granted_at: r.granted_at,
        granted_by: r.granted_by,
        permissions: r.permissions,
        valid_until: r.valid_until,
    })
    .collect();

    let user_groups: Vec<GroupItem> = sqlx::query!(
        r#"SELECT g.name, m.source, extract(epoch FROM m.added_at)::bigint AS "added_at!"
           FROM user_group_member m JOIN user_group g ON g.id = m.group_id
           WHERE m.user_id = $1::text::uuid ORDER BY g.name"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| GroupItem {
        name: r.name,
        source: r.source,
        added_at: r.added_at,
    })
    .collect();

    Ok((credentials, webauthn_keys, held_roles, user_groups))
}

/// The roles, memberships, disablings and suspensions of the person that
/// ended.
async fn past(conn: &mut PgConnection, id: &str) -> Result<Vec<PastItem>, CoreError> {
    Ok(sqlx::query_as!(
        PastItem,
        r#"SELECT h.kind, CASE h.kind WHEN 'user_role' THEN h.value
                              WHEN 'right_suspended' THEN h.object::text
                              ELSE g.name END AS name,
                  extract(epoch FROM h.started_at)::bigint AS "started_at!",
                  extract(epoch FROM h.ended_at)::bigint AS "ended_at!"
           FROM access_history h LEFT JOIN user_group g ON g.id = h.object
           WHERE h.kind IN ('user_role', 'user_group_member', 'user_disabled', 'right_suspended')
             AND h.subject = $1::text::uuid
           ORDER BY h.started_at, h.id"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?)
}

/// Rights, rules that name the person or one of their groups, past ones
/// included, access requests.
async fn access(
    conn: &mut PgConnection,
    id: &str,
) -> Result<(Vec<RightItem>, Vec<RuleItem>, Vec<RequestItem>), CoreError> {
    let rights: Vec<RightItem> = sqlx::query!(
        r#"SELECT r.id::text AS "id!", res.name AS resource, a.name AS account, r.protocol,
                  r.functions, r.valid_from, r.valid_until, r.max_session_secs, r.max_file_mib,
                  r.created_by,
                  extract(epoch FROM r.created_at)::bigint AS "created_at!",
                  extract(epoch FROM r.revoked_at)::bigint AS revoked_at, r.revoked_by
           FROM access_right r
           JOIN target_account a ON a.id = r.account_id
           JOIN resource res ON res.id = a.resource_id
           WHERE r.user_id = $1::text::uuid ORDER BY r.created_at, r.id"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| RightItem {
        id: r.id,
        resource: r.resource,
        account: r.account,
        protocol: r.protocol,
        functions: r.functions,
        valid_from: r.valid_from,
        valid_until: r.valid_until,
        max_session_secs: r.max_session_secs,
        max_file_mib: r.max_file_mib,
        created_by: r.created_by,
        created_at: r.created_at,
        revoked_at: r.revoked_at,
        revoked_by: r.revoked_by,
    })
    .collect();

    let applying: Vec<RuleItem> = sqlx::query!(
        r#"SELECT r.id::text AS "id!", g.name AS "user_group?", res.name AS "resource?",
                  a.name AS "account?", ag.name AS "account_group?", r.protocols, r.effect,
                  r.functions, r.max_session_secs, r.max_file_mib, r.valid_from, r.valid_until, r.created_by,
                  extract(epoch FROM r.created_at)::bigint AS "created_at!",
                  extract(epoch FROM r.revoked_at)::bigint AS revoked_at, r.revoked_by
           FROM access_rule r
           LEFT JOIN user_group g ON g.id = r.user_group_id
           LEFT JOIN target_account a ON a.id = r.account_id
           LEFT JOIN resource res ON res.id = a.resource_id
           LEFT JOIN account_group ag ON ag.id = r.account_group_id
           WHERE r.user_id = $1::text::uuid
              OR r.user_group_id IN (SELECT group_id FROM user_group_member
                                     WHERE user_id = $1::text::uuid
                                     UNION
                                     SELECT object FROM access_history
                                     WHERE kind = 'user_group_member'
                                       AND subject = $1::text::uuid)
           ORDER BY r.created_at, r.id"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| RuleItem {
        id: r.id,
        user_group: r.user_group,
        resource: r.resource,
        account: r.account,
        account_group: r.account_group,
        protocols: r.protocols,
        effect: r.effect,
        functions: r.functions,
        max_session_secs: r.max_session_secs,
        max_file_mib: r.max_file_mib,
        valid_from: r.valid_from,
        valid_until: r.valid_until,
        created_by: r.created_by,
        created_at: r.created_at,
        revoked_at: r.revoked_at,
        revoked_by: r.revoked_by,
    })
    .collect();

    let access_requests = requests(conn, id).await?;
    Ok((rights, applying, access_requests))
}

/// The access requests of the person. The decider and the approvers are
/// other people: their identity stays out.
async fn requests(conn: &mut PgConnection, id: &str) -> Result<Vec<RequestItem>, CoreError> {
    Ok(sqlx::query!(
        r#"SELECT q.id::text AS "id!", res.name AS resource, a.name AS account, q.protocol,
                  q.functions, q.starts_at, q.duration_secs, q.reason, q.basis, q.state,
                  q.created_at, q.expires_at, q.decided_at, q.decision_reason, q.ended_at,
                  q.approvals_required, q.ticket,
                  ARRAY(SELECT p.approved_at FROM access_request_approval p
                         WHERE p.request_id = q.id ORDER BY p.approved_at, p.approver_id)
                      AS "approved_at!",
                  ARRAY(SELECT p.reason FROM access_request_approval p
                         WHERE p.request_id = q.id ORDER BY p.approved_at, p.approver_id)
                      AS "approval_reasons!: Vec<Option<String>>"
           FROM access_request q
           JOIN target_account a ON a.id = q.account_id
           JOIN resource res ON res.id = a.resource_id
           WHERE q.requester_id = $1::text::uuid ORDER BY q.created_at, q.id"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| RequestItem {
        id: r.id,
        resource: r.resource,
        account: r.account,
        protocol: r.protocol,
        functions: r.functions,
        starts_at: r.starts_at,
        duration_secs: r.duration_secs,
        reason: r.reason,
        basis: r.basis,
        state: r.state,
        created_at: r.created_at,
        expires_at: r.expires_at,
        decided_at: r.decided_at,
        decision_reason: r.decision_reason,
        ended_at: r.ended_at,
        ticket: r.ticket,
        approvals_required: r.approvals_required,
        approvals: r
            .approved_at
            .into_iter()
            .zip(r.approval_reasons)
            .map(|(approved_at, reason)| ApprovalItem {
                approved_at,
                reason,
            })
            .collect(),
    })
    .collect())
}

/// What the person decided about the requests of others.
async fn decisions(conn: &mut PgConnection, id: &str) -> Result<Vec<DecisionItem>, CoreError> {
    Ok(sqlx::query!(
        r#"SELECT request_id::text AS "access_request!", 'approved' AS "decision!",
                  approved_at AS "decided_at!", reason
           FROM access_request_approval WHERE approver_id = $1::text::uuid
           UNION ALL
           SELECT id::text, 'denied', decided_at, decision_reason
           FROM access_request WHERE decided_by = $1::text::uuid AND state = 'denied'
           ORDER BY 3, 1"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| DecisionItem {
        access_request: r.access_request,
        decision: r.decision,
        decided_at: r.decided_at,
        reason: r.reason,
    })
    .collect())
}

/// The review of the rights of the person, and their own decisions as a
/// reviewer. Who decided about them, and about whom they decided, are other
/// people: their identity stays out.
async fn reviews(conn: &mut PgConnection, id: &str) -> Result<Reviews, CoreError> {
    let used = sqlx::query!(
        r#"SELECT k.source::text AS "right!", a.last_used_day::bigint * 86400 AS last_used_at,
                  a.kept_day::bigint * 86400 AS kept_at, f.flagged_at AS "flagged_at?",
                  s.suspended_at AS "suspended_at?", s.origin AS "origin?"
           FROM (SELECT source FROM right_activity WHERE user_id = $1::text::uuid
                 UNION SELECT source FROM dormant_right WHERE user_id = $1::text::uuid
                 UNION SELECT source FROM right_suspension WHERE user_id = $1::text::uuid) k
           LEFT JOIN right_activity a ON a.user_id = $1::text::uuid AND a.source = k.source
           LEFT JOIN dormant_right f ON f.user_id = $1::text::uuid AND f.source = k.source
           LEFT JOIN right_suspension s ON s.user_id = $1::text::uuid AND s.source = k.source
           ORDER BY k.source"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| RightUseItem {
        right: r.right,
        last_used_at: r.last_used_at,
        kept_at: r.kept_at,
        flagged_at: r.flagged_at,
        suspended_at: r.suspended_at,
        suspended_for: r.origin,
    })
    .collect();
    let about = sqlx::query!(
        r#"SELECT c.id::text AS "campaign!", i.source::text AS "right!", c.opened_at,
                  c.deadline_at, i.decision, i.decided_at
           FROM review_item i JOIN review_campaign c ON c.id = i.campaign_id
           WHERE i.user_id = $1::text::uuid ORDER BY c.opened_at, c.id, i.source"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| ReviewItem {
        campaign: r.campaign,
        right: r.right,
        opened_at: r.opened_at,
        deadline_at: r.deadline_at,
        decision: r.decision,
        decided_at: r.decided_at,
    })
    .collect();
    let made = sqlx::query!(
        r#"SELECT campaign_id::text AS "campaign!",
                  count(*) FILTER (WHERE decision = 'confirmed') AS "confirmed!",
                  count(*) FILTER (WHERE decision = 'withdrawn') AS "withdrawn!",
                  min(decided_at) AS "first_at!", max(decided_at) AS "last_at!"
           FROM review_item WHERE decided_by = $1::text::uuid
           GROUP BY campaign_id ORDER BY 4, 1"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| ReviewerItem {
        campaign: r.campaign,
        confirmed: r.confirmed,
        withdrawn: r.withdrawn,
        first_at: r.first_at,
        last_at: r.last_at,
    })
    .collect();
    Ok(Reviews { used, about, made })
}

/// The emergency accesses of the person, and their reviews of those of
/// others: the identity of the other one stays out.
async fn emergencies(conn: &mut PgConnection, id: &str) -> Result<Emergencies, CoreError> {
    let opened = sqlx::query_as!(
        EmergencyItem,
        r#"SELECT e.id::text AS "id!", res.name AS resource, a.name AS account, e.protocol,
                  e.source_rule_id::text AS "rule!", e.reason, e.ticket, e.ticket_check,
                  e.opened_at, e.valid_until, e.ended_at, e.review_due_at, e.reviewed_at,
                  e.verdict, e.review_note
           FROM emergency_access e
           JOIN target_account a ON a.id = e.account_id
           JOIN resource res ON res.id = a.resource_id
           WHERE e.user_id = $1::text::uuid ORDER BY e.opened_at, e.id"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?;
    let reviewed = sqlx::query_as!(
        EmergencyReviewItem,
        r#"SELECT id::text AS "emergency_access!", reviewed_at AS "reviewed_at!",
                  verdict AS "verdict!", review_note AS "review_note!"
           FROM emergency_access WHERE reviewed_by = $1::text::uuid ORDER BY reviewed_at, id"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(Emergencies { opened, reviewed })
}

/// Login sessions, access sessions and their recordings.
async fn sessions(
    conn: &mut PgConnection,
    id: &str,
) -> Result<(Vec<LoginItem>, Vec<SessionItem>, Vec<RecordingItem>), CoreError> {
    let login_sessions: Vec<LoginItem> = sqlx::query!(
        r#"SELECT id::text AS "id!", channel, started_at, expires_at,
                  extract(epoch FROM revoked_at)::bigint AS revoked_at, revoked_by,
                  revocation_reason
           FROM login_session WHERE user_id = $1::text::uuid ORDER BY started_at, id"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| LoginItem {
        id: r.id,
        channel: r.channel,
        started_at: r.started_at,
        expires_at: r.expires_at,
        revoked_at: r.revoked_at,
        revoked_by: r.revoked_by,
        revocation_reason: r.revocation_reason,
    })
    .collect();

    let access_sessions: Vec<SessionItem> = sqlx::query!(
        r#"SELECT s.id::text AS "id!", g.login_session_id::text AS "login_session!",
                  res.name AS resource, g.account, g.protocol, g.channel, s.opened_at,
                  s.closed_at, s.close_reason, s.bytes_to_target, s.bytes_from_target,
                  EXISTS (SELECT 1 FROM retention_hold h WHERE h.session_id = s.id)
                      AS "held!"
           FROM access_session s
           JOIN access_grant g ON g.jti = s.jti
           JOIN login_session l ON l.id = g.login_session_id
           JOIN resource res ON res.id = g.resource_id
           WHERE l.user_id = $1::text::uuid ORDER BY s.opened_at, s.id"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| SessionItem {
        id: r.id,
        login_session: r.login_session,
        resource: r.resource,
        account: r.account,
        protocol: r.protocol,
        channel: r.channel,
        opened_at: r.opened_at,
        closed_at: r.closed_at,
        close_reason: r.close_reason,
        bytes_to_target: r.bytes_to_target,
        bytes_from_target: r.bytes_from_target,
        litigation_hold: r.held,
    })
    .collect();

    let recordings: Vec<RecordingItem> = sqlx::query!(
        r#"SELECT t.session_id::text AS "session!", t.format AS "format!", t.state AS "state!",
                  t.started_at AS "started_at!",
                  t.sealed_at, t.sha256, t.size, t.end_reason, t.code,
                  t.wrapped_key IS NOT NULL OR t.key_destroyed_at IS NOT NULL AS "encrypted!",
                  t.key_kid, t.key_destroyed_at, t.purged_at
           FROM (SELECT session_id, segment, format, state, started_at, sealed_at, sha256, size,
                        end_reason, code, wrapped_key, key_kid, key_destroyed_at, purged_at
                 FROM session_transcript
                 UNION ALL
                 SELECT c.session_id, c.segment, f.format, 'incomplete', f.started_at, c.sealed_at,
                        c.sha256, c.size, NULL, 'REC-E007', c.wrapped_key, c.key_kid,
                        c.key_destroyed_at, f.purged_at
                 FROM transcript_segment c JOIN session_transcript f USING (session_id)) t
           JOIN access_session s ON s.id = t.session_id
           JOIN access_grant g ON g.jti = s.jti
           JOIN login_session l ON l.id = g.login_session_id
           WHERE l.user_id = $1::text::uuid ORDER BY t.started_at, t.session_id, t.segment"#,
        id,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| RecordingItem {
        access_session: r.session,
        format: r.format,
        state: r.state,
        started_at: r.started_at,
        sealed_at: r.sealed_at,
        sha256: r.sha256.as_deref().map(hex),
        size: r.size,
        end_reason: r.end_reason,
        code: r.code,
        encrypted: r.encrypted,
        recording_kid: r.key_kid,
        key_destroyed_at: r.key_destroyed_at,
        purged_at: r.purged_at,
    })
    .collect();

    Ok((login_sessions, access_sessions, recordings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ostena_audit::{ActorKind, ChainId, Field, Outcome, Value};
    use proptest::prelude::*;

    fn record(actor_kind: ActorKind, actor: &str, fields: Vec<Field>) -> Record {
        Record {
            chain_id: ChainId::from_bytes([1; 16]),
            seq: 2,
            prev_hash: [0; 32],
            time_ms: 1,
            outcome: Outcome::Success,
            actor_kind,
            actor: actor.into(),
            event: "login.succeeded".into(),
            fields,
        }
    }

    fn uuid_field(name: &str, u: [u8; 16]) -> Field {
        Field {
            name: name.into(),
            value: Value::Uuid(u),
        }
    }

    #[test]
    fn records_of_the_person_are_found() {
        let user = Uuid::from_bytes([7; 16]);
        let session = [8; 16];
        let ids: HashSet<[u8; 16]> = [user.to_bytes(), session].into_iter().collect();
        assert!(concerns(
            &record(ActorKind::User, &user.to_string(), vec![]),
            &user,
            &ids
        ));
        // Admin actions on the person, events of their sessions.
        assert!(concerns(
            &record(
                ActorKind::Admin,
                "root",
                vec![uuid_field("user_id", user.to_bytes())]
            ),
            &user,
            &ids
        ));
        assert!(concerns(
            &record(
                ActorKind::Agent,
                "agent",
                vec![uuid_field("access_session", session)]
            ),
            &user,
            &ids
        ));
        // Another user; the name of the person as an actor of another kind,
        // or as text, is not an identifier.
        assert!(!concerns(
            &record(
                ActorKind::User,
                &Uuid::from_bytes([9; 16]).to_string(),
                vec![]
            ),
            &user,
            &ids
        ));
        assert!(!concerns(
            &record(ActorKind::Admin, &user.to_string(), vec![]),
            &user,
            &ids
        ));
        assert!(!concerns(
            &record(
                ActorKind::Peer,
                "192.0.2.1",
                vec![Field {
                    name: "user_id".into(),
                    value: Value::Bytes(user.to_bytes().to_vec()),
                }]
            ),
            &user,
            &ids
        ));
    }

    #[test]
    fn the_buffer_is_capped() {
        let mut out = Capped {
            buf: Vec::new(),
            max: 4,
            over: false,
        };
        assert!(out.write_all(b"abcd").is_ok());
        assert!(out.write_all(b"e").is_err());
        assert!(out.over);
        assert_eq!(out.buf, b"abcd");
    }

    proptest! {
        #[test]
        fn only_listed_uuids_match(
            listed in proptest::collection::vec(any::<[u8; 16]>(), 0..8),
            other in any::<[u8; 16]>(),
        ) {
            let user = Uuid::from_bytes([0xee; 16]);
            let mut ids: HashSet<[u8; 16]> = listed.iter().copied().collect();
            ids.insert(user.to_bytes());
            let r = record(ActorKind::Agent, "a", vec![uuid_field("x", other)]);
            prop_assert_eq!(concerns(&r, &user, &ids), ids.contains(&other));
        }
    }
}
