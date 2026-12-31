//! The documented audit events and a builder that turns one into the next
//! record of a chain (ADR-0012).

use crate::AuditError;
use crate::ids::ChainId;
use crate::record::{ActorKind, Digest, Field, Outcome, Record, Value, ZERO_DIGEST, record_hash};

macro_rules! event_kinds {
    ($($(#[$doc:meta])* $variant:ident => $name:literal,)+) => {
        /// Every event the core, or the vault, writes to its audit chain. The decoder accepts
        /// any well-formed name (an older verifier reads newer chains); the
        /// writer only emits these.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum EventKind {
            $($(#[$doc])* $variant,)+
        }

        impl EventKind {
            /// Every event kind.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The name written in the record.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }
        }
    };
}

event_kinds! {
    /// First record of a chain (seq 1).
    AuditChainStarted => "audit.chain_started",
    /// The head signer started (kid, heartbeat).
    AuditSigningStarted => "audit.signing_started",
    /// Events could not be written (count, reason); written once the chain
    /// is writable again.
    AuditEventsLost => "audit.events_lost",
    /// An administrator acknowledged a reported break of the chain.
    AuditBreakAcknowledged => "audit.break_acknowledged",
    /// An export was produced (first and last seq).
    AuditExported => "audit.exported",
    /// A head was time-stamped by an RFC 3161 authority: head number and
    /// hash, `genTime`, policy and the token (ADR-0012).
    AuditHeadTimestamped => "audit.head_timestamped",
    /// A head could not be time-stamped (code, reason); written once per
    /// run of failures.
    AuditTimestampFailed => "audit.timestamp_failed",
    /// Everything up to `last_seq` was written to the syslog collector
    /// `destination` (its position, ADR-0012); at most every minute.
    AuditForwarded => "audit.forwarded",
    /// The export to a syslog collector stopped (destination, code,
    /// reason); written once per run of failures.
    AuditForwardFailed => "audit.forward_failed",
    /// An agent dropped session reports: its encrypted queue was full
    /// (`lost_count`, first and last drop) or could not be read back
    /// (`complete` false: the number is unknown) (ADR-0012).
    AgentReportsLost => "agent.reports_lost",
    /// The core started.
    CoreStarted => "core.started",
    /// The core stopped.
    CoreStopped => "core.stopped",
    /// Migrations were applied.
    CoreMigrated => "core.migrated",
    /// Applied migrations were reverted with their down migrations
    /// (`ostena core migrate --revert-to`).
    CoreMigrationReverted => "core.migration_reverted",
    /// Development only: the database did not authenticate the core by peer.
    CoreDatabaseNotPeer => "core.database_not_peer",
    /// A weakening option is in effect (outside production).
    ConfigWaiver => "config.waiver",
    /// The agent registry cannot be read.
    CoreRegistryUnavailable => "core.registry_unavailable",
    /// The agent registry is readable again.
    CoreRegistryRestored => "core.registry_restored",
    /// An enrolment token was issued (never the token itself).
    EnrollTokenIssued => "enroll.token_issued",
    /// An enrolment token was consumed.
    EnrollTokenConsumed => "enroll.token_consumed",
    /// An enrolment attempt was refused.
    EnrollTokenRejected => "enroll.token_rejected",
    /// An agent enrolled and received its certificate.
    AgentEnrolled => "agent.enrolled",
    /// An agent certificate was renewed.
    AgentCertificateRenewed => "agent.certificate_renewed",
    /// An agent was revoked.
    AgentRevoked => "agent.revoked",
    /// The name to read of an agent was set or cleared (ADR-0053):
    /// granting, an administrator chooses which one to revoke by it.
    AgentRenamed => "agent.renamed",
    /// A signed file of update was deposited for the agents (ADR-0063):
    /// granting.
    AgentReleaseAdded => "agent.release_added",
    /// The update of an agent was ordered (ADR-0063): granting.
    AgentUpdateOrdered => "agent.update_ordered",
    /// An order was withdrawn before it left, by an administrator, or by the
    /// core after the failure of another one.
    AgentUpdateCancelled => "agent.update_cancelled",
    /// An agent has not been seen for five minutes (ADR-0066); written once.
    AgentSilent => "agent.silent",
    /// An agent said silent is connected again.
    AgentAnswers => "agent.back",
    /// The update of an agent ended, one way or the other.
    AgentUpdateFinished => "agent.update_finished",
    /// The tunnels of a revoked agent were closed.
    AgentRevocationApplied => "agent.revocation_applied",
    /// A certificate renewal was refused.
    AgentRenewalRefused => "agent.renewal_refused",
    /// An agent tunnel was established.
    TunnelAgentConnected => "tunnel.agent_connected",
    /// An agent tunnel was refused.
    TunnelRefused => "tunnel.refused",
    /// A grant signing key joined the key set pushed to the agents.
    GrantKeyActivated => "grant.key_activated",
    /// The core no longer signs the grants in double signature: its hybrid
    /// key left the configuration. Granting: P-256 alone is accepted again.
    GrantKeyWithdrawn => "grant.key_withdrawn",
    /// A native SSH access was granted: a grant issued to an agent.
    AccessSshGranted => "access.ssh_granted",
    /// A native SSH access was refused (code, reason).
    AccessSshRefused => "access.ssh_refused",
    /// A session opened: grant checked, jti consumed by the core.
    AccessSessionOpened => "access.session_opened",
    /// A session request was refused (code, reason).
    AccessSessionRefused => "access.session_refused",
    /// A session ended (reason, bytes).
    AccessSessionClosed => "access.session_closed",
    /// The core brought the end of an open session forward after an
    /// installation of the policy (ADR-0031): refused, or shortened.
    /// Protective.
    AccessSessionDeadlineChanged => "access.session_deadline_changed",
    /// A supervisor cut an open session (ADR-0045): its reason, whether the
    /// agent was connected. Protective.
    AccessSessionCut => "access.session_cut",
    /// A supervisor writes to the user of an open session (ADR-0045): the
    /// text. Granting: not sent without its record.
    AccessSessionMessageSent => "access.session_message_sent",
    /// A supervisor starts to watch an open session (ADR-0045): the reason.
    /// Granting: nothing is shown without its record.
    AccessSessionObserved => "access.session_observed",
    /// A supervisor no longer watches a session (ADR-0045): how long it
    /// lasted. Best effort.
    AccessSessionObservationEnded => "access.session_observation_ended",
    /// The SSH host key of an agent was certified.
    SshHostCertified => "ssh.host_certified",
    /// The SSH host key of an agent was not certified (code, reason).
    SshHostKeyRefused => "ssh.host_key_refused",
    /// A login session was revoked.
    LoginSessionRevoked => "login_session.revoked",
    /// The agents concerned by a login revocation were told.
    LoginSessionRevocationApplied => "login_session.revocation_applied",
    /// A user was created.
    UserCreated => "user.created",
    /// A user was disabled (their login sessions revoked).
    UserDisabled => "user.disabled",
    /// An administrator enabled a disabled user again (ADR-0052). Granting.
    UserEnabled => "user.enabled",
    /// A link to choose a password and pair an authenticator application was
    /// created for a user (ADR-0052). Granting.
    UserInvited => "user.invited",
    /// The link was used: the person has new factors. Granting.
    UserInvitationUsed => "user.invitation_used",
    /// The factors of a disabled user were deleted (ADR-0033, section 7):
    /// which ones (`factors`), never the name. Protective in the
    /// transaction of the disabling, granting in the hourly pass.
    UserFactorsErased => "user.factors_erased",
    /// A disabled user was erased (ADR-0033, section 7): their UUID, the
    /// origin (`command`, with the length and keyed hash of the reason, or
    /// `retention`, with the period), never the name. Granting, in the
    /// transaction of the erasure.
    UserErased => "user.erased",
    /// `ostena login` succeeded: a login session opened and its user
    /// certificate issued (ADR-0010).
    LoginSucceeded => "login.succeeded",
    /// `ostena login` was refused (internal cause, never told the client).
    LoginRefused => "login.refused",
    /// An account was locked after too many failed logins.
    LoginLocked => "login.locked",
    /// The password of a user was set by an administrator.
    UserPasswordSet => "user.password_set",
    /// The TOTP enrolment of a user was confirmed.
    UserTotpEnrolled => "user.totp_enrolled",
    /// The TOTP secret of a user was removed or replaced by a new pending
    /// one.
    UserTotpReset => "user.totp_reset",
    /// An administrator unlocked an account.
    UserUnlocked => "user.unlocked",
    /// A resource was added to the inventory.
    ResourceCreated => "resource.created",
    /// The settings of a resource were replaced (ADR-0054): granting, the
    /// next sessions go where they say.
    ResourceChanged => "resource.changed",
    /// A resource was disabled: nobody opens it, its sessions end.
    ResourceDisabled => "resource.disabled",
    /// A disabled resource serves again.
    ResourceEnabled => "resource.enabled",
    /// A resource that never served was deleted, with its accounts.
    ResourceDeleted => "resource.deleted",
    /// An administrator had the gateways of a group try to reach a target
    /// (ADR-0054); no session was opened.
    ResourceTested => "resource.tested",
    /// An account of a resource was disabled: nobody opens it, its sessions
    /// end.
    TargetAccountDisabled => "target_account.disabled",
    /// A disabled account of a resource serves again.
    TargetAccountEnabled => "target_account.enabled",
    /// A target account was added to a resource.
    TargetAccountCreated => "target_account.created",
    /// The password of a target account is now kept by the vault, or by the
    /// gateways again (`custody`, ADR-0038, section 10). Granting.
    TargetAccountCustodySet => "target_account.custody_set",
    /// A right was granted.
    RightGranted => "right.granted",
    /// A right was revoked.
    RightRevoked => "right.revoked",
    /// A gateway group was created or changed (name, SSH host names,
    /// scope policy).
    GatewayGroupUpdated => "gateway_group.updated",
    /// The command of an SSH `exec`, by its keyed hash and length
    /// (ADR-0016): its text is in the transcript.
    AccessSshExec => "access.ssh_exec",
    /// A session transcript was sealed: its file, SHA-256 and size, complete
    /// or not (ADR-0016).
    TranscriptSealed => "transcript.sealed",
    /// A transcript stream was refused (unknown session, malformed, limit,
    /// storage).
    TranscriptRefused => "transcript.refused",
    /// A browser session ended without activity, or at its absolute end
    /// (ADR-0020); its login session is revoked.
    WebSessionExpired => "web_session.expired",
    /// A browser session was presented from another source than the one
    /// that opened it; it is revoked (ADR-0020).
    WebSessionSourceChanged => "web_session.source_changed",
    /// The user of a browser session gave both factors again; the cookie
    /// got a new value (ADR-0020).
    WebSessionReauthenticated => "web_session.reauthenticated",
    /// A role was given to a user.
    UserRoleGranted => "user.role_granted",
    /// A role was taken from a user.
    UserRoleRevoked => "user.role_revoked",
    /// A file transfer (sftp, scp, rsync) started in an SSH session, under
    /// the transfer function of the right (ADR-0010): the file names are in
    /// the transcript.
    AccessSshTransfer => "access.ssh_transfer",
    /// A request of an SSH session refused by the agent for lack of a
    /// function of the right (transfer, forwarding, agent, X11), as recorded
    /// in the transcript (ADR-0010).
    AccessSshRequestRefused => "access.ssh_request_refused",
    /// A port forwarding channel (`direct-tcpip`: `-L`, `-W`, `ProxyJump`)
    /// relayed under the port forwarding function of the right (ADR-0010).
    AccessSshForward => "access.ssh_forward",
    /// A synchronisation of an identity source ended (counts, duration;
    /// ADR-0021).
    IdentitySyncCompleted => "identity.sync_completed",
    /// No server of an identity source answers (code, reason).
    IdentitySourceUnavailable => "identity.source_unavailable",
    /// A server of an identity source answers again.
    IdentitySourceRestored => "identity.source_restored",
    /// A user of an identity source was created in the core.
    IdentityUserProvisioned => "identity.user_provisioned",
    /// A user disabled by its identity source was enabled again by it.
    IdentityUserReenabled => "identity.user_reenabled",
    /// The identity provider changed the name of a user through SCIM
    /// (ADR-0040, section 9). Granting.
    IdentityUserUpdated => "identity.user_updated",
    /// A SCIM client was created for an identity source. Granting.
    ScimClientCreated => "scim.client_created",
    /// A token was issued to a SCIM client: its expiry, never the token.
    /// Granting.
    ScimTokenIssued => "scim.token_issued",
    /// A SCIM client was revoked. Protective.
    ScimClientRevoked => "scim.client_revoked",
    /// More departures were admitted for a time. Granting.
    ScimDeparturesAllowed => "scim.departures_allowed",
    /// A request was refused: too many people would lose something. Best
    /// effort.
    ScimDeparturesRefused => "scim.departures_refused",
    /// A SCIM request without a valid token was refused. Best effort.
    ScimClientRefused => "scim.client_refused",
    /// A group of the provider was tied to a group of the core. Granting.
    ScimGroupLinked => "scim.group_linked",
    /// A group of the provider is no longer tied. Protective.
    ScimGroupUnlinked => "scim.group_unlinked",
    /// A person entered an application that trusts Ostena, under one of its
    /// accounts: the grant is consumed by the core (ADR-0047). Granting.
    FederationAsserted => "federation.asserted",
    /// A request of such an application, or of the person it sent, was
    /// refused (code, reason). Best effort.
    FederationRefused => "federation.refused",
    /// An application exchanged its code for the tokens of a session. Best
    /// effort.
    FederationTokenIssued => "federation.token_issued",
    /// A code already used was presented again: the access token it gave is
    /// revoked. Protective.
    FederationCodeReplayed => "federation.code_replayed",
    /// An application was told of the end of a session, or could not be.
    /// Best effort.
    FederationLogoutSent => "federation.logout_sent",
    /// An application that trusts Ostena was declared, changed or removed;
    /// never its secret. Granting.
    FederationClientChanged => "federation.client_changed",
    /// A group of users was created for a group rule of a source.
    UserGroupCreated => "user_group.created",
    /// A user joined a group of users (rule of a source).
    UserGroupMemberAdded => "user_group.member_added",
    /// A user left a group of users.
    UserGroupMemberRemoved => "user_group.member_removed",
    /// An access asked by a browser session was granted: a grant issued
    /// for the browser gateway (ADR-0020).
    AccessWebGranted => "access.web_granted",
    /// An access asked by a browser session was refused (code, reason).
    AccessWebRefused => "access.web_refused",
    /// A grant presented by its browser session opened the WebSocket of the
    /// gateway (ADR-0020): granting, with the marking of the grant.
    GatewayOpened => "gateway.opened",
    /// A session of the portal goes on over another connection, on this
    /// core or on the other one of the pair, once decided again (ADR-0041,
    /// section 9). Granting.
    GatewayResumed => "gateway.resumed",
    /// A WebSocket of the gateway refused after its session was
    /// authenticated (grant, agent).
    GatewayRefused => "gateway.refused",
    /// A WebSocket of the gateway ended (reason, bytes in each direction).
    GatewayClosed => "gateway.closed",
    /// A version of the access policy was compiled and installed in the
    /// decision point (ADR-0022).
    PolicyInstalled => "policy.installed",
    /// The access policy could not be reloaded: the decision point refuses
    /// every access until the next installation (ADR-0022).
    PolicyInvalidated => "policy.invalidated",
    /// An access rule was created (ADR-0022): granting for an allowing
    /// rule, protective for a refusal.
    AccessRuleCreated => "access_rule.created",
    /// An access rule was revoked: protective.
    AccessRuleRevoked => "access_rule.revoked",
    /// A group of target accounts was created.
    AccountGroupCreated => "account_group.created",
    /// A target account joined a group of accounts: granting.
    AccountGroupMemberAdded => "account_group.member_added",
    /// A target account left a group of accounts: protective.
    AccountGroupMemberRemoved => "account_group.member_removed",
    /// An access window was created (ADR-0031): granting, a rule may name
    /// it.
    AccessScheduleCreated => "access_schedule.created",
    /// A network of origin was created (ADR-0064): granting, a rule may
    /// name it.
    SourceNetworkCreated => "source_network.created",
    /// The time zone of a resource was set or cleared (ADR-0031): granting,
    /// it moves the windows that follow the target.
    ResourceTimeZoneSet => "resource.time_zone_set",
    /// The display name of a resource was set or cleared: granting, users
    /// choose their target by it.
    ResourceDisplayNameSet => "resource.display_name_set",
    /// A host was declared in the farm of an RDP resource, or its pinned
    /// certificate replaced (ADR-0042): granting, a redirection may lead
    /// there.
    RdpFarmMemberSet => "rdp_farm.member_set",
    /// A host was removed from the farm of an RDP resource (ADR-0042):
    /// protective.
    RdpFarmMemberRemoved => "rdp_farm.member_removed",
    /// The load balancing information of a farm was set, or cleared
    /// (without `load_balance_info`; ADR-0042): granting, protective when
    /// it goes with the last member.
    RdpFarmLoadBalanceInfoSet => "rdp_farm.load_balance_info_set",
    /// The application an RDP resource opens instead of the desktop was set,
    /// or cleared (without `remote_app`; ADR-0048): granting, its users
    /// reach another part of the target.
    ResourceRemoteAppSet => "resource.remote_app_set",
    /// Whether the target of an RDP resource ends its Windows sessions
    /// itself, instead of the agent, was set (ADR-0026, section 8):
    /// granting, it opens targets the agent refuses.
    ResourceSessionEndSet => "resource.session_end_set",
    /// An account that holds incompatible administration roles, allowed by
    /// `core.admin.allow_role_cumulation`, used one of them (best effort).
    AdminRoleCumulationUsed => "admin.role_cumulation_used",
    /// An identity provider authenticated a user of the portal (ADR-0021,
    /// sources fédérées): a browser session opened, waiting for the second
    /// factor or not.
    LoginFederated => "login.federated",
    /// A logout was propagated to an identity provider, or received from
    /// it (best effort).
    IdentityLogoutPropagated => "identity.logout_propagated",
    /// A WebAuthn authenticator was registered by its user (ADR-0021):
    /// granting, with its algorithm.
    WebAuthnCredentialRegistered => "webauthn.credential_registered",
    /// A WebAuthn authenticator was removed by its user, or disabled by the
    /// core for a signature counter that went back: protective.
    WebAuthnCredentialDisabled => "webauthn.credential_disabled",
    /// A workstation asked for a device authorization (`ostena login
    /// --device`, ADR-0021).
    DeviceRequested => "device.requested",
    /// A signed-in user approved a device authorization in the portal.
    DeviceApproved => "device.approved",
    /// A signed-in user denied a device authorization in the portal.
    DeviceDenied => "device.denied",
    /// A sealed session recording was served to the player of the portal
    /// (ADR-0023): granting, nothing is served without it. The session of
    /// another user, for the audit role, carries `role` and the mandatory
    /// `reason` (plan M3, R8).
    RecordingViewed => "recording.viewed",
    /// The words shown by the recordings were searched (ADR-0046): by whom,
    /// the keyed hash of the query, how many passages were shown.
    RecordingSearched => "recording.searched",
    /// The role `audit` was shown some lines of the recording of another
    /// user, found by a search (ADR-0046).
    RecordingExcerptShown => "recording.excerpt_shown",
    /// A grant of the direct door of the native RDP server was issued and
    /// pushed to the connected agents of its group (ADR-0028): granting.
    AccessNativeGranted => "access.native_granted",
    /// The core certified the listener key of an agent for its native RDP
    /// listeners (ADR-0028): names, end of validity.
    RdpListenerCertified => "rdp.listener_certified",
    /// The core refused to certify the listener key of an agent (code,
    /// reason).
    RdpListenerRefused => "rdp.listener_refused",
    /// A signed single-use `.rdp` file was issued with its grant
    /// (ADR-0028, section 3): jti, life of the grant, mode (`direct` or
    /// `gateway`), signature algorithm. Granting, in the transaction that
    /// records the grant.
    AccessRdpFileIssued => "access.rdp_file_issued",
    /// A launch code of a web application was exchanged for the cookie of
    /// one public host of its session (ADR-0030, section 4).
    WebAppLaunched => "web_app.launched",
    /// A sealed transcript or recording past `core.retention.recordings_days`
    /// was purged (ADR-0033): session, format, size and SHA-256 of the
    /// sealed file. Granting, written before the file is removed from the
    /// write-once storage; `ostena audit verify --transcripts` accepts the
    /// absence of a file purged so.
    RecordingPurged => "recording.purged",
    /// Operational rows past `core.retention.sessions_days` were deleted
    /// (ADR-0033): counts of access sessions, grants and login sessions,
    /// and the limit. Granting, in the transaction of the deletion.
    RetentionPurged => "retention.purged",
    /// An access session was held for a litigation (ADR-0033): neither it
    /// nor its recording is purged until the hold is removed. Granting,
    /// with the reason.
    RetentionHoldAdded => "retention.hold_added",
    /// The litigation hold of an access session was removed, with the
    /// reason. Granting.
    RetentionHoldRemoved => "retention.hold_removed",
    /// A user asked for an access out of its window or out of any right
    /// (ADR-0031, § 8): account, protocol, range, length and keyed hash of
    /// the reason; at best.
    AccessRequestCreated => "access_request.created",
    /// A second account with the role `policy` approved a request: the
    /// allowing rule created for its range (granting). With two approvals
    /// required (ADR-0039), the last one.
    AccessRequestApproved => "access_request.approved",
    /// An approval that leaves others to come (ADR-0039): how many count,
    /// how many are required (granting).
    AccessRequestApprovalAdded => "access_request.approval_added",
    /// A second account with the role `policy` denied a request, with a
    /// reason; at best.
    AccessRequestDenied => "access_request.denied",
    /// A request was not decided within `core.approval.request_ttl_secs`,
    /// or its range passed; at best.
    AccessRequestExpired => "access_request.expired",
    /// The requester withdrew a pending request; at best.
    AccessRequestCancelled => "access_request.cancelled",
    /// The ticket system did not confirm the ticket of a request, or did not
    /// answer (ADR-0039, section 12): nothing was created nor approved. Best
    /// effort.
    TicketRefused => "access_request.ticket_refused",
    /// A person opened an emergency access, without approver, under a rule
    /// that allows it (ADR-0039, section 11): the rule created, its end, the
    /// review due. Granting; critical at the SIEM, sent ahead of the rest.
    EmergencyOpened => "emergency.opened",
    /// An emergency access was refused (code); best effort.
    EmergencyRefused => "emergency.refused",
    /// An emergency access was ended before its time, by the person or by a
    /// holder of the role `policy`. Protective.
    EmergencyEnded => "emergency.ended",
    /// Someone else reviewed an emergency access: its verdict, the length
    /// and the keyed hash of the note. Granting.
    EmergencyReviewed => "emergency.reviewed",
    /// The review of an emergency access is still to be made. Best effort.
    EmergencyReviewReminder => "emergency.review_reminder",
    /// The review of an emergency access is late; written again every day
    /// until it is made. Granting; critical at the SIEM.
    EmergencyReviewOverdue => "emergency.review_overdue",
    /// What the requests for an access require (ADR-0039), for everything,
    /// a resource or a group of accounts, was set: approvals and ticket.
    /// Granting: it may ask for less than before.
    ApprovalRequirementSet => "approval_requirement.set",
    /// Such a requirement was removed (granting).
    ApprovalRequirementRemoved => "approval_requirement.removed",
    /// The sessions of everything, a resource or a group of accounts need a
    /// supervisor who watches them (ADR-0045, section 7). Granting.
    SupervisionRequirementSet => "supervision_requirement.set",
    /// They no longer do, by that setting (granting).
    SupervisionRequirementRemoved => "supervision_requirement.removed",
    /// A campaign of review of the rights was opened, on the rights held at
    /// its instant (ADR-0040, section 10). Granting.
    ReviewOpened => "recertification.opened",
    /// The deadline of a campaign was put off, once, for want of answers.
    /// Granting.
    ReviewPostponed => "recertification.postponed",
    /// An administrator put off the deadline of a campaign. Granting.
    ReviewExtended => "recertification.extended",
    /// An administrator stopped a campaign: nothing unanswered is
    /// suspended. Granting.
    ReviewCancelled => "recertification.cancelled",
    /// A campaign is over: what was confirmed, withdrawn, suspended.
    /// Granting.
    ReviewClosed => "recertification.closed",
    /// The deadline of a campaign comes near. Best effort.
    ReviewReminder => "recertification.reminder",
    /// A periodic campaign could not be opened. Best effort.
    ReviewOpenRefused => "recertification.open_refused",
    /// A reviewer confirmed the right of a person. Granting.
    RightConfirmed => "right.confirmed",
    /// A right was taken from one person: withdrawn by a reviewer
    /// (protective), not confirmed in time or unused for long (granting:
    /// without its record, it stays).
    RightSuspended => "right.suspended",
    /// An administrator gave a suspended right back. Granting.
    RightRestored => "right.restored",
    /// Rights were found unused for long. Best effort.
    RightsDormant => "right.dormant",
    /// A user of the audit role had the keyed hash of a login name computed
    /// by the core, to compare it with a `login.refused` for an unknown
    /// name (ADR-0016, amendment of 2026-12-07): the hash, its key
    /// identifier and the length, never the name.
    AuditNameHmacComputed => "audit.name_hmac_computed",
    /// A user of the audit role exported the data of a person (`ostena
    /// audit user-export`, right of access, GDPR art. 15): the person
    /// (`user_id`), the SHA-256 and size of the document served, the
    /// number of events of the person in it and the range of the chain
    /// read. Granting: nothing is served unless it is recorded.
    UserDataExported => "user.data_exported",
    /// A user of the audit role read who had access to what at a past
    /// instant (`ostena audit access-at`, ADR-0040): the instant (`at`),
    /// what was asked (person, resource, account), and the digest of the
    /// answer.
    AccessHistoryRead => "access_history.read",
    /// A user of the audit role read the journal in the portal (ADR-0055):
    /// the topic and the text asked for, the records shown (`results`,
    /// `first_seq`, `last_seq`). Granting: nothing is shown without it.
    AuditJournalRead => "audit.journal_read",
    /// The current epoch of the chain was closed (ADR-0034): its number and
    /// its first seq. Granting; the head signed right after it, covering
    /// it, is the closing head of the epoch.
    AuditEpochClosed => "audit.epoch_closed",
    /// The next epoch started, linked to the closing head of the previous
    /// one (`head_no`, `head_hash`), with the key of the signer (`kid`,
    /// `p256_public`). Granting, written right after the closing head.
    AuditEpochStarted => "audit.epoch_started",
    /// A closed epoch was retired from the database by its owner, after
    /// the comparison of its export (ADR-0034): epoch, first and last seq,
    /// closing head, heads deleted, SHA-256 of the export, retention.
    /// Granting, in the transaction of the deletion.
    AuditEpochRetired => "audit.epoch_retired",
    /// The keys both nodes of a pair share were sealed for the other node
    /// (`ostena core pair keys export`, ADR-0041): its name (`name`), the
    /// SHA-256 of its request (`fingerprint`) and of the envelope
    /// (`sha256`). Granting: the envelope is not written without it.
    CorePairKeysExported => "core.pair_keys_exported",
    /// The primary goes on without its standby (`ostena core pair solo`,
    /// ADR-0041): the other node (`name`) and what the relay said of it
    /// (`reason`). What is acknowledged from here on is on one disk only.
    /// Written right after the change, which alone lets it be written.
    CorePairSolo => "core.pair_solo",
    /// The synchronous standby (`name`) is required again: this record is
    /// acknowledged by both nodes.
    CorePairRestored => "core.pair_restored",
    /// A core became active on its database (ADR-0041, section 4): its
    /// `term`, the `timeline` of PostgreSQL, `node` in a pair, `reason`
    /// (`first_start`, `restart`, `promotion`), and `clean`: false if the
    /// previous core did not stop in order, so that at most 256
    /// best-effort events may be missing before it. Granting, before any
    /// listener and any other record of this core.
    CoreNodeActivated => "core.node_activated",
    /// This core was paired with its vault (ADR-0038, section 3): the
    /// authority of the vault (`fingerprint`), its identifier there
    /// (`peer_id`), its certificate and the grant keys it gave. Granting:
    /// the identity is not installed without it.
    CoreVaultPaired => "core.vault_paired",
    /// The certificate of this core at its vault was renewed, with a new
    /// key: end of validity. Best effort.
    CoreVaultRenewed => "core.vault_renewed",
    /// The vault started, sealed (ADR-0038, section 9). Every `vault.…`
    /// event is written to the chain of the vault, never to the core's; the
    /// actor `core` of its records is the vault itself (`vault`). Granting.
    VaultStarted => "vault.started",
    /// The vault stopped, its keys erased. Protective.
    VaultStopped => "vault.stopped",
    /// The keys of the vault were created, or created again before its
    /// first unsealing (`restart`): sharing, never a share. Granting.
    VaultInitialised => "vault.initialised",
    /// A custodian gave a share for `purpose`; more are needed. Protective.
    VaultShareGiven => "vault.share_given",
    /// A share was refused, or the shares given opened nothing (code).
    /// Protective.
    VaultShareRefused => "vault.share_refused",
    /// The shares given so far were erased: by an administrator, or after
    /// their time (`reason`). Protective.
    VaultEntryErased => "vault.entry_erased",
    /// A quorum of shares opened the vault. Granting.
    VaultUnsealed => "vault.unsealed",
    /// The keys were erased from memory. Protective.
    VaultSealed => "vault.sealed",
    /// New shares were made, the former ones still valid. Granting.
    VaultRekeyStarted => "vault.rekey_started",
    /// The new shares replaced the former ones. Granting.
    VaultRekeyConfirmed => "vault.rekey_confirmed",
    /// The new shares were given up. Protective.
    VaultRekeyCancelled => "vault.rekey_cancelled",
    /// A new master key is in use (`kid`). Granting.
    VaultMasterRotated => "vault.master_rotated",
    /// A former master key that protects nothing any more was destroyed
    /// (`kid`). Granting: it is kept until this can be written.
    VaultMasterDestroyed => "vault.master_destroyed",
    /// A sheet and its first version were created: account, SHA-256 of the
    /// sheet. Granting.
    VaultSheetCreated => "vault.sheet_created",
    /// A version was added to a sheet and put into use. Granting.
    VaultVersionAdded => "vault.version_added",
    /// A sheet was disabled for good. Protective.
    VaultSheetDisabled => "vault.sheet_disabled",
    /// Every version of every sheet was opened and checked: counts.
    /// Granting: the result is not given without it.
    VaultChecked => "vault.checked",
    /// The certification authority of the vault was drawn, by the first
    /// unsealing that finds none: its `fingerprint`. Granting.
    VaultAuthorityCreated => "vault.authority_created",
    /// The authority of the SSH certificates was drawn, by the first
    /// unsealing that finds none: its public half and `fingerprint`.
    /// Granting.
    VaultSshAuthorityCreated => "vault.ssh_authority_created",
    /// An administrator had the next authority of the SSH certificates drawn
    /// (its public half and `fingerprint`); it signs nothing yet. In the
    /// chain of the vault, as the next ones (ADR-0038, section 11).
    /// Granting.
    VaultSshAuthorityPrepared => "vault.ssh_authority_prepared",
    /// Whether a target (`destinations`, `account`) trusts both authorities
    /// was looked at, by a login or from its file (`method`: `probe`,
    /// `file`); refused, with what it does not trust (`reason`), if not.
    /// Granting: nothing is confirmed without it.
    VaultSshAccessChecked => "vault.ssh_access_checked",
    /// Another authority signs the SSH certificates from now on, the one of
    /// this `fingerprint` (`reason`: `switch`, `revert`). Granting.
    VaultSshAuthoritySwitched => "vault.ssh_authority_switched",
    /// An authority of the SSH certificates was destroyed: the former one
    /// (`reason`: `withdraw`), or the next one given up (`cancel`).
    /// Granting: it is kept until this can be written.
    VaultSshAuthorityDestroyed => "vault.ssh_authority_destroyed",
    /// The authority certified a key of the network listener of the vault:
    /// certificate, end of validity. Granting.
    VaultServerCertified => "vault.server_certified",
    /// An administrator made a pairing token (`enrollment_id`), for a core
    /// or for one agent of a group; never its content. Granting.
    VaultPeerInvited => "vault.peer_invited",
    /// A core or an agent spent its token and got a certificate; an agent
    /// gave its envelope key (`envelope_sha256`), a core its grant keys.
    /// Granting.
    VaultPeerEnrolled => "vault.peer_enrolled",
    /// A pairing was refused (code, reason): wrong or used token, wrong
    /// proof, other agent or group; `burned` when the token is of no more
    /// use. Protective.
    VaultPeerRefused => "vault.peer_refused",
    /// An administrator compared the grant keys of a core and validated it.
    /// Granting.
    VaultPeerConfirmed => "vault.peer_confirmed",
    /// An administrator said from which `addresses` an agent opens its SSH
    /// sessions; none: it gets no certificate. Granting.
    VaultPeerAddressesSet => "vault.peer_addresses_set",
    /// A paired core announced another set of grant keys: version and
    /// fingerprint. Accepted alone, so to watch. Granting.
    VaultGrantKeysChanged => "vault.grant_keys_changed",
    /// A paired client got a certificate for a new key. Granting.
    VaultPeerRenewed => "vault.peer_renewed",
    /// A paired client used its new certificate: the former one is refused
    /// from now on. Protective.
    VaultPeerCertificateRetired => "vault.peer_certificate_retired",
    /// A core or an agent is refused from now on, its connections closed:
    /// by an administrator of the vault, or an agent by its core.
    /// Protective.
    VaultPeerRevoked => "vault.peer_revoked",
    /// The vault released a secret to an agent, against a grant (ADR-0038,
    /// section 5): grant, login session, account and resource, sheet and
    /// version, where it may be presented, by which path; never the secret
    /// nor a digest of it. For SSH, a certificate and no secret: its
    /// `serial`, its end (`valid_until`) and the `fingerprint` of the key it
    /// certifies, which are in the log of `sshd`, as the grant (`ID`). In
    /// the chain of the vault, as the next one.
    /// Granting, in the transaction that spends the grant, before anything
    /// is sent.
    SecretReleased => "secret.released",
    /// The vault refused a release to an authenticated agent (code): at
    /// most 60 records a minute for one agent. Protective.
    SecretReleaseRefused => "secret.release_refused",
    /// An administrator set how the password of a sheet is rotated, or that
    /// it no longer is (`method`: `none`). In the chain of the vault, as the
    /// next ones (ADR-0038, section 12). Granting.
    VaultRotationSet => "vault.rotation_set",
    /// An administrator asked for a rotation now, or for a try of the
    /// password in use (`reason`). Granting.
    VaultRotationOrdered => "vault.rotation_ordered",
    /// The next password of a sheet was drawn and sealed (`next_version`),
    /// with why (`reason`); nothing was sent yet. Granting.
    SecretRotationPrepared => "secret.rotation_prepared",
    /// The next password is about to be sent to the target: from here on,
    /// either may be the valid one. Granting, before it is sent.
    SecretRotationStarted => "secret.rotation_started",
    /// The target accepted the next password, which is in use from now on.
    /// Granting: without it, the change is concluded again later.
    SecretRotated => "secret.rotated",
    /// A rotation did not go through (`code`, `reason`); the password in use
    /// is still the one of the sheet, or is to be found out. Protective.
    SecretRotationFailed => "secret.rotation_failed",
    /// The target accepts none of the passwords kept: nothing is released
    /// nor tried until an administrator acts. Protective.
    SecretRotationIncident => "secret.rotation_incident",
    /// The target accepted the password in use, tried at the request of an
    /// administrator. Granting.
    SecretRotationChecked => "secret.rotation_checked",
    /// Former versions of a secret, out of use for longer than
    /// `vault.rotation.keep_days`, were destroyed (`versions`). Granting.
    SecretVersionsDestroyed => "secret.versions_destroyed",
    /// An administrator of the vault let the password of a sheet be shown to
    /// a person, or no longer (`duration_secs`: how long before it is
    /// changed; none: no longer). Granting (ADR-0038, section 13).
    VaultCheckoutSet => "vault.checkout_set",
    /// A password was encrypted to the page of a person, against an order
    /// signed by the core (`checkout`, `user_id`, `approvers`), and when it
    /// is changed (`valid_until`). Never the password. Granting, before the
    /// answer is sent.
    SecretShown => "secret.shown",
    /// The vault refused to show a password (`code`). Protective.
    SecretShowRefused => "secret.show_refused",
    /// A person asked to see a password of the vault: account, length and
    /// keyed hash of the reason. Best effort.
    CheckoutCreated => "checkout.created",
    /// One of several people accepted such a request. Granting.
    CheckoutApprovalAdded => "checkout.approval_added",
    /// The last approval of such a request. Granting.
    CheckoutApproved => "checkout.approved",
    /// Such a request was refused. Protective.
    CheckoutDenied => "checkout.denied",
    /// The person gave up such a request. Protective.
    CheckoutCancelled => "checkout.cancelled",
    /// The core signs the order to show the password: written before it
    /// leaves for the vault. Granting.
    CheckoutOrdered => "checkout.ordered",
    /// The vault answered, and the envelope goes to the page of the person
    /// (`sheet_id`, `sheet_version`, `valid_until`). The core does not read
    /// it. Granting: without it, nothing is sent to the page.
    CheckoutShown => "checkout.shown",
    /// A request to see a password, or its display, was refused (`code`).
    /// Best effort.
    CheckoutRefused => "checkout.refused",
    /// Accesses given for more than a week end in the next one (`count`,
    /// `valid_until` the end of that week); once a day at most, each access
    /// counted once (ADR-0066).
    RightsEndingSoon => "right.ending_soon",
    /// An alert destination was created (ADR-0066): name, server, topics,
    /// and whether the messages carry names. Granting: what the bastion
    /// tells leaves for there.
    AlertDestinationCreated => "alert_destination.created",
    /// An alert destination was changed. Granting.
    AlertDestinationChanged => "alert_destination.changed",
    /// An alert destination was deleted. Granting: it hides nothing.
    AlertDestinationDeleted => "alert_destination.deleted",
    /// A trial message was sent to an alert destination, or refused
    /// (`code`). Granting.
    AlertTested => "alert.tested",
    /// The alerts no longer reach a destination (`code`); written once per
    /// run of failures. Best effort.
    AlertFailed => "alert.failed",
    /// They reach it again. Best effort.
    AlertRestored => "alert.restored",
    /// The machines and the privileged accounts of a directory were read,
    /// to choose destinations among them (ADR-0067): the source and how
    /// many. Granting, written before they are shown.
    IdentityDiscovered => "identity.discovered",
    /// A backup of the database was written (`backup_id`, `sha256`, `size`,
    /// `backup_time`). Granting, after the file (ADR-0043).
    BackupCreated => "backup.created",
    /// The database was restored from a backup, whose chain ended at
    /// `last_seq`: what was written after it is lost. Granting, before
    /// anything else is written (ADR-0043).
    AuditRestored => "audit.restored",
}

/// Field names of the documented events. None contains a fragment that the
/// log redaction treats as sensitive (`key`, `token`, `secret`, …), so the
/// same names can be mirrored in the structured logs: a public key is
/// `p256_public`, a key identifier `kid`, an enrolment token `enrollment_id`.
pub mod field {
    /// Agent UUID.
    pub const AGENT_ID: &str = "agent_id";
    /// Gateway group UUID.
    pub const GROUP_ID: &str = "group_id";
    /// Identifier of an enrolment token (never the token).
    pub const ENROLLMENT_ID: &str = "enrollment_id";
    /// Certificate serial number.
    pub const SERIAL: &str = "serial";
    /// SHA-256 fingerprint of a certificate.
    pub const FINGERPRINT: &str = "fingerprint";
    /// End of validity, Unix seconds.
    pub const NOT_AFTER: &str = "not_after";
    /// Key identifier (8 bytes).
    pub const KID: &str = "kid";
    /// A public key, uncompressed SEC1.
    pub const P256_PUBLIC: &str = "p256_public";
    /// A hybrid public key, longer than a field may be: its encoding cut
    /// into pieces of 256 bytes, in this order (ADR-0044).
    pub const HYBRID_PUBLIC: [&str; 8] = [
        "hybrid_public_1",
        "hybrid_public_2",
        "hybrid_public_3",
        "hybrid_public_4",
        "hybrid_public_5",
        "hybrid_public_6",
        "hybrid_public_7",
        "hybrid_public_8",
    ];
    /// Remote address.
    pub const PEER_ADDR: &str = "peer_addr";
    /// Stable error or refusal code (e.g. `TUN-E012`).
    pub const CODE: &str = "code";
    /// Human-readable reason.
    pub const REASON: &str = "reason";
    /// The code of the advice the person went against, told before
    /// (ADR-0052).
    pub const ADVICE: &str = "advice";
    /// Someone agrees each time to the access of the rule (ADR-0052).
    pub const ON_REQUEST: &str = "on_request";
    /// Number of lost events.
    pub const LOST_COUNT: &str = "lost_count";
    /// First sequence number of a range.
    pub const FIRST_SEQ: &str = "first_seq";
    /// Last sequence number of a range.
    pub const LAST_SEQ: &str = "last_seq";
    /// Head number.
    pub const HEAD_NO: &str = "head_no";
    /// Number of an epoch of the chain, from 1 (ADR-0034).
    pub const EPOCH: &str = "epoch";
    /// Hash of a head (`audit.head_timestamped`).
    pub const HEAD_HASH: &str = "head_hash";
    /// `genTime` of a time-stamp token, Unix milliseconds.
    pub const STAMPED_AT: &str = "stamped_at";
    /// Policy of a time-stamping authority (dotted OID).
    pub const POLICY: &str = "policy";
    /// The `address` of a syslog collector of the audit export.
    pub const DESTINATION: &str = "destination";
    /// Heartbeat of the head signer, in seconds.
    pub const HEARTBEAT_SECS: &str = "heartbeat_secs";
    /// Schema version after migration.
    pub const SCHEMA_VERSION: &str = "schema_version";
    /// Binary version.
    pub const VERSION: &str = "version";
    /// Name of a weakening option.
    pub const OPTION: &str = "option";
    /// Number of closed tunnels.
    pub const CLOSED_TUNNELS: &str = "closed_tunnels";
    /// Failed attempts of an enrolment token so far.
    pub const FAILURES: &str = "failures";
    /// Whether an enrolment token is burned (too many failures).
    pub const BURNED: &str = "burned";
    /// Expiry, Unix seconds.
    pub const EXPIRES_AT: &str = "expires_at";
    /// Version announced by an agent.
    pub const AGENT_VERSION: &str = "agent_version";
    /// Versions of the migrations applied, comma separated.
    pub const MIGRATIONS: &str = "migrations";
    /// Time of the first event of a range, Unix ms.
    pub const FIRST_MS: &str = "first_ms";
    /// Time of the last event of a range, Unix ms.
    pub const LAST_MS: &str = "last_ms";
    /// Number of heads (in an export).
    pub const HEAD_COUNT: &str = "head_count";
    /// User UUID.
    pub const USER_ID: &str = "user_id";
    /// Login session UUID (`ostena login`).
    pub const LOGIN_SESSION: &str = "login_session";
    /// Resource UUID.
    pub const RESOURCE_ID: &str = "resource_id";
    /// Target account UUID.
    pub const ACCOUNT_ID: &str = "account_id";
    /// Right UUID.
    pub const RIGHT_ID: &str = "right_id";
    /// Session UUID (an access, not a login session).
    pub const ACCESS_SESSION: &str = "access_session";
    /// Grant identifier (16 bytes).
    pub const JTI: &str = "jti";
    /// A name: user, resource, group.
    pub const NAME: &str = "name";
    /// Name of a core node in its pair (ADR-0041).
    pub const NODE: &str = "node";
    /// Term of the active core: higher at every activation (ADR-0041).
    pub const TERM: &str = "term";
    /// Timeline of PostgreSQL: one more after each promotion.
    pub const TIMELINE: &str = "timeline";
    /// Whether the previous core stopped in order.
    pub const CLEAN: &str = "clean";
    /// Display name of a user, or of a resource (`-` when cleared).
    pub const DISPLAY_NAME: &str = "display_name";
    /// Resource name, as asked.
    pub const RESOURCE: &str = "resource";
    /// Account on a target.
    pub const ACCOUNT: &str = "account";
    /// Protocol (`ssh`, `rdp`, `vnc`, `web`).
    pub const PROTOCOL: &str = "protocol";
    /// Target host.
    pub const HOST: &str = "host";
    /// Target port.
    pub const PORT: &str = "port";
    /// SHA-256 of a user certificate.
    pub const CERTIFICATE_SHA256: &str = "certificate_sha256";
    /// Address of a client, `ip:port`; by reference, without its port
    /// (ADR-0036).
    pub const CLIENT_ADDR: &str = "client_addr";
    /// Port of [`CLIENT_ADDR`], when the address is a reference.
    pub const CLIENT_PORT: &str = "client_port";
    /// Port of [`PEER_ADDR`], when the address is a reference.
    pub const PEER_PORT: &str = "peer_port";
    /// Names given with an export (ADR-0036).
    pub const NAMES: &str = "names";
    /// Maximum session length, seconds.
    pub const MAX_SESSION_SECS: &str = "max_session_secs";
    /// Largest file transferred, MiB; absent without limit.
    pub const MAX_FILE_MIB: &str = "max_file_mib";
    /// End of validity of a right, Unix seconds.
    pub const VALID_UNTIL: &str = "valid_until";
    /// SSH host names of a gateway group, comma separated.
    pub const HOST_NAMES: &str = "host_names";
    /// Version of a pushed scope policy.
    pub const POLICY_VERSION: &str = "policy_version";
    /// Bytes sent to the target.
    pub const BYTES_TO_TARGET: &str = "bytes_to_target";
    /// Bytes received from the target.
    pub const BYTES_FROM_TARGET: &str = "bytes_from_target";
    /// Number of agents told.
    pub const NOTIFIED_AGENTS: &str = "notified_agents";
    /// Number of login sessions revoked.
    pub const REVOKED_SESSIONS: &str = "revoked_sessions";
    /// HMAC of a one-time code (`sha1`, `sha256`).
    pub const HMAC: &str = "hmac";
    /// End of an account lockout, Unix seconds.
    pub const LOCKED_UNTIL: &str = "locked_until";
    /// SHA-256 of a file (transcript).
    pub const SHA256: &str = "sha256";
    /// Size of a file, in bytes.
    pub const SIZE: &str = "size";
    /// Number of events (transcript lines after the header).
    pub const EVENTS: &str = "events";
    /// Invalid UTF-8 sequences replaced by U+FFFD.
    pub const INVALID_UTF8: &str = "invalid_utf8";
    /// Bytes of output recorded.
    pub const OUTPUT_BYTES: &str = "output_bytes";
    /// Keyed hash (HMAC-SHA-256) of a command.
    pub const COMMAND_HMAC: &str = "command_hmac";
    /// Keyed hash (HMAC-SHA-256) of a query of the search (ADR-0046).
    pub const QUERY_HMAC: &str = "query_hmac";
    /// Number of passages of recordings shown.
    pub const PASSAGES: &str = "passages";
    /// Length, in bytes.
    pub const LENGTH: &str = "length";
    /// Whether a transcript is complete (ended by its end frame).
    pub const COMPLETE: &str = "complete";
    /// Whether a sealed file is immutable on disk (write-once storage).
    pub const IMMUTABLE: &str = "immutable";
    /// Format of a sealed recording file (`mkv`; absent: asciicast).
    pub const FORMAT: &str = "format";
    /// Number, from 1, of a part of a recording that several cores wrote,
    /// each in its own file (ADR-0041); absent from a recording in one file.
    pub const SEGMENT: &str = "segment";
    /// Whether a segment is the last one of its recording.
    pub const FINAL: &str = "final";
    /// How a login session is opened: `cli` (`ostena login`) or `web` (the
    /// portal).
    pub const CHANNEL: &str = "channel";
    /// A role of the portal (`admin`).
    pub const ROLE: &str = "role";
    /// The source a browser session is bound to (IPv4 address or IPv6 /64).
    pub const SOURCE: &str = "source";
    /// Functions of a right beyond the session, comma separated
    /// (`transfer`, `port-forwarding`, `clipboard-to-target`…, ADR-0022).
    pub const FUNCTIONS: &str = "functions";
    /// Rights bits of a grant (ADR-0004).
    pub const RIGHTS: &str = "rights";
    /// Transfer protocol (`sftp`, `scp`, `rsync`).
    pub const TRANSFER: &str = "transfer";
    /// A refused request, as the agent names it.
    pub const REQUEST: &str = "request";
    /// Identity source of a user (`local` or the name of a directory;
    /// ADR-0021).
    pub const IDENTITY_SOURCE: &str = "identity_source";
    /// Name of a group of users.
    pub const USER_GROUP: &str = "user_group";
    /// DN of an entry in a directory.
    pub const DIRECTORY_DN: &str = "directory_dn";
    /// A directory server, `host:port`.
    pub const SERVER: &str = "server";
    /// Users read from a source.
    pub const USERS_SEEN: &str = "users_seen";
    /// Users created.
    pub const USERS_CREATED: &str = "users_created";
    /// Users updated (name, display name, groups, enabled again).
    pub const USERS_UPDATED: &str = "users_updated";
    /// Users disabled.
    pub const USERS_DISABLED: &str = "users_disabled";
    /// Duration, milliseconds.
    pub const DURATION_MS: &str = "duration_ms";
    /// Version of the access policy that decided (ADR-0022).
    pub const PDP_VERSION: &str = "pdp_version";
    /// The rule of the access policy retained or in cause (ADR-0022).
    pub const RULE_ID: &str = "rule_id";
    /// Version of the access policy replaced at an installation.
    pub const PREVIOUS_VERSION: &str = "previous_version";
    /// Number of rules of an access policy.
    pub const RULES: &str = "rules";
    /// Compilation time of an access policy, microseconds.
    pub const COMPILE_MICROS: &str = "compile_micros";
    /// The refusal of functions that narrowed an access (ADR-0022).
    pub const RESTRICTED_BY: &str = "restricted_by";
    /// End of the access window open when an access was granted, Unix
    /// seconds (ADR-0031).
    pub const WINDOW_UNTIL: &str = "window_until";
    /// Access window (schedule) UUID (ADR-0031).
    pub const SCHEDULE_ID: &str = "schedule_id";
    /// End of an open session as the core set it, Unix seconds (ADR-0031).
    pub const DEADLINE_AT: &str = "deadline_at";
    /// Whether an open session is refused by the policy now (ADR-0031): it
    /// ends after the warning of the agent.
    pub const REFUSED: &str = "refused";
    /// Name of an access window.
    pub const SCHEDULE: &str = "schedule";
    /// IANA time zone of an access window or of a resource (ADR-0031).
    pub const TIME_ZONE: &str = "time_zone";
    /// Whether an access window follows the time zone of the target.
    pub const TARGET_ZONE: &str = "target_zone";
    /// Ranges of an access window, e.g. `mon-fri/08:00-18:00`.
    pub const SLOTS: &str = "slots";
    /// Network of origin UUID (ADR-0064).
    pub const NETWORK_ID: &str = "network_id";
    /// Name of a network of origin.
    pub const NETWORK: &str = "network";
    /// Prefixes of a network of origin, e.g. `10.2.0.0/16`.
    pub const PREFIXES: &str = "prefixes";
    /// Group of target accounts UUID.
    pub const ACCOUNT_GROUP_ID: &str = "account_group_id";
    /// Name of a group of target accounts.
    pub const ACCOUNT_GROUP: &str = "account_group";
    /// Group of users UUID.
    pub const USER_GROUP_ID: &str = "user_group_id";
    /// Effect of an access rule (`allow`, `deny`, `deny_functions`).
    pub const EFFECT: &str = "effect";
    /// Protocols of an access rule, comma separated.
    pub const PROTOCOLS: &str = "protocols";
    /// Every administration role held, comma separated.
    pub const ROLES: &str = "roles";
    /// The route of the API used, e.g. `DELETE /api/v1/login-sessions/{id}`.
    pub const ROUTE: &str = "route";
    /// The first factor of a login: `password`, `kerberos`.
    pub const AUTH_METHOD: &str = "auth_method";
    /// A Kerberos client principal, `name@REALM`.
    pub const PRINCIPAL: &str = "principal";
    /// The algorithm that signed an assertion of an identity provider
    /// (`ES256`, `RS256`, `PS256`; ADR-0009), or a `.rdp` file
    /// (`ecdsa-p256-sha256`, `rsa-pkcs1-sha256`, `none` in development;
    /// ADR-0028).
    pub const SIGNATURE_ALGORITHM: &str = "signature_algorithm";
    /// The second factor of a login: `totp`, `webauthn`, `source` (attested
    /// by the identity provider), `radius` or `pending`.
    pub const SECOND_FACTOR: &str = "second_factor";
    /// A WebAuthn authenticator registered in the core (its UUID, not the
    /// credential ID of the authenticator).
    pub const AUTHENTICATOR_ID: &str = "authenticator_id";
    /// A device authorization (`ostena login --device`), its identifier.
    pub const DEVICE_REQUEST: &str = "device_request";
    /// The encryption type of an accepted Kerberos ticket
    /// (`aes256-cts-hmac-sha384-192`, or a SHA-1 type of RFC 3962, a
    /// deviation of ADR-0009); `ticket/session` when the session key is of
    /// another type.
    pub const ENCTYPE: &str = "enctype";
    /// The RDP port of a resource (ADR-0019).
    pub const RDP_PORT: &str = "rdp_port";
    /// The RDP authentication mode of a resource: `delegation` or
    /// `restricted_admin` (ADR-0019).
    pub const RDP_MODE: &str = "rdp_mode";
    /// The DNS name of an RDP target (ADR-0019).
    pub const RDP_TARGET_NAME: &str = "rdp_target_name";
    /// The DNS name of a host of an RDS farm (ADR-0042).
    pub const FARM_MEMBER: &str = "farm_member";
    /// The load balancing information a farm is asked with (ADR-0042).
    pub const LOAD_BALANCE_INFO: &str = "load_balance_info";
    /// The program an RDP resource opens instead of the desktop (ADR-0048);
    /// its arguments are not recorded.
    pub const REMOTE_APP: &str = "remote_app";
    /// The target ends its Windows sessions itself (ADR-0026, section 8).
    pub const TARGET_ENDS_SESSIONS: &str = "target_ends_sessions";
    /// The host of the farm an RDP session was redirected to and lived on,
    /// as the agent reports it (ADR-0042); absent without redirection.
    pub const REDIRECTED_TO: &str = "redirected_to";
    /// Whether [`REDIRECTED_TO`] was a declared member of the farm when the
    /// session ended.
    pub const REDIRECTED_TO_DECLARED: &str = "redirected_to_declared";
    /// The door of a native access (ADR-0028, ADR-0029): `rdp-direct`,
    /// `vnc-native`.
    pub const DOOR: &str = "door";
    /// The life of a grant, seconds (a `.rdp` file, ADR-0028).
    pub const TTL_SECS: &str = "ttl_secs";
    /// How a `.rdp` file reaches the agent: `direct` (the direct door of
    /// the native RDP server) or `gateway` (its RD Gateway), ADR-0028.
    pub const RDP_FILE_MODE: &str = "rdp_file_mode";
    /// The VNC port of a resource (ADR-0029).
    pub const VNC_PORT: &str = "vnc_port";
    /// How a VNC target is secured: `vencrypt` or `legacy` (ADR-0029).
    pub const VNC_SECURITY: &str = "vnc_security";
    /// The DNS name of a VNC target (ADR-0029).
    pub const VNC_TARGET_NAME: &str = "vnc_target_name";
    /// The legacy types declared for a VNC target, space separated
    /// (`ard`, `vnc_auth`, `none`, `plain`; ADR-0029).
    pub const VNC_LEGACY: &str = "vnc_legacy";
    /// What the agent plays towards a VNC target: `none`, `password` or
    /// `account` (ADR-0029); never the secret.
    pub const VNC_AUTH: &str = "vnc_auth";
    /// The certificate pinned for a VNC target, when the resource also has
    /// one for RDP ([`CERTIFICATE_SHA256`]; ADR-0029).
    pub const VNC_CERTIFICATE_SHA256: &str = "vnc_certificate_sha256";
    /// The allowed origins of a web application, space separated
    /// (ADR-0030).
    pub const WEB_ORIGINS: &str = "web_origins";
    /// How a web application is served: `proxy` or `isolated`.
    pub const WEB_MODE: &str = "web_mode";
    /// How the certificate of a web application is trusted: `spki_pin` or
    /// `pki`.
    pub const WEB_TRUST: &str = "web_trust";
    /// The allowed paths of a web application, space separated.
    pub const WEB_PATHS: &str = "web_paths";
    /// 1 when TLS 1.2 is admitted towards a web application.
    pub const WEB_TLS12: &str = "web_tls12";
    /// The authentication the agent plays towards a web application:
    /// `none`, `basic`, `header`, `form` or `form_hidden_fields` (a form
    /// whose page is read first; ADR-0030, PR 7b2); never the secret.
    pub const WEB_AUTH: &str = "web_auth";
    /// The public host of a web application session
    /// (`<id>.<apps domain>`).
    pub const WEB_HOST: &str = "web_host";
    /// A retention period, days (ADR-0033).
    pub const RETENTION_DAYS: &str = "retention_days";
    /// The limit of a purge: what ended before it went, Unix seconds.
    pub const PURGED_BEFORE: &str = "purged_before";
    /// Access sessions deleted by a purge.
    pub const PURGED_SESSIONS: &str = "purged_sessions";
    /// Grants deleted by a purge.
    pub const PURGED_GRANTS: &str = "purged_grants";
    /// Login sessions deleted by a purge.
    pub const PURGED_LOGIN_SESSIONS: &str = "purged_login_sessions";
    /// Access requests deleted by a purge, with the rules of their
    /// approvals.
    pub const PURGED_ACCESS_REQUESTS: &str = "purged_access_requests";
    /// An access request (ADR-0031, § 8).
    pub const ACCESS_REQUEST: &str = "access_request";
    /// Start of a validity range, Unix seconds.
    pub const VALID_FROM: &str = "valid_from";
    /// Length asked for an access, seconds.
    pub const DURATION_SECS: &str = "duration_secs";
    /// HMAC-SHA-256 of the reason of a request or of a decision, keyed by
    /// the command key of the transcripts (ADR-0016); the reason itself
    /// stays in the database.
    pub const REASON_HMAC: &str = "reason_hmac";
    /// The text a supervisor wrote to the user of a session (ADR-0045).
    pub const MESSAGE: &str = "message";
    /// Approvals of a request that count, the one recorded included
    /// (ADR-0039).
    pub const APPROVALS: &str = "approvals";
    /// Approvals that a request, or a requirement, asks for.
    pub const APPROVALS_REQUIRED: &str = "approvals_required";
    /// The earlier approvers counted with the actor of the last approval:
    /// UUIDs, comma separated.
    pub const EARLIER_APPROVERS: &str = "earlier_approvers";
    /// A request to see a password of the vault (UUID), the same in the
    /// chain of the core and in the one of the vault (ADR-0038).
    pub const CHECKOUT: &str = "checkout";
    /// Everybody who approved: UUIDs, comma separated.
    pub const APPROVERS: &str = "approvers";
    /// Identifier of a backup (ADR-0043).
    pub const BACKUP_ID: &str = "backup_id";
    /// When a backup was begun, Unix seconds.
    pub const BACKUP_TIME: &str = "backup_time";
    /// Whether a requirement asks for a ticket number.
    pub const TICKET_REQUIRED: &str = "ticket_required";
    /// The session needs a supervisor who watches it.
    pub const SUPERVISED: &str = "supervised";
    /// The web application opened in an isolated browser (ADR-0013): its
    /// recording is a Matroska file.
    pub const ISOLATED: &str = "isolated";
    /// Length of the ticket number of a request.
    pub const TICKET_LENGTH: &str = "ticket_length";
    /// HMAC-SHA-256 of the ticket number of a request, keyed as
    /// [`REASON_HMAC`]; the number itself stays in the database.
    pub const TICKET_HMAC: &str = "ticket_hmac";
    /// What the ticket system answered for an emergency access: `none`,
    /// `unchecked`, `valid`, `refused` or `unavailable` (ADR-0039).
    pub const TICKET_CHECK: &str = "ticket_check";
    /// The emergency access (UUID) that a rule, a grant or a session comes
    /// from (ADR-0039, section 11).
    pub const EMERGENCY_ACCESS: &str = "emergency_access";
    /// The longest emergency access that a rule allows, seconds.
    pub const EMERGENCY_SECS: &str = "emergency_secs";
    /// When the review of an emergency access is due, Unix seconds.
    pub const REVIEW_DUE_AT: &str = "review_due_at";
    /// Announcements made of a review still to be made, this one included.
    pub const NOTICES: &str = "notices";
    /// Verdict of a review: `justified` or `not_justified`.
    pub const VERDICT: &str = "verdict";
    /// Keyed hash (HMAC-SHA-256) of a login name that matches no account
    /// (ADR-0016, amendment of 2026-12-07): written instead of the name.
    pub const NAME_HMAC: &str = "name_hmac";
    /// Whether a sealed recording is encrypted at rest (ADR-0035).
    pub const ENCRYPTED: &str = "encrypted";
    /// Identifier of the master key that wraps the key of an encrypted
    /// recording (ADR-0035).
    pub const RECORDING_KID: &str = "recording_kid";
    /// Whether the purge destroyed the wrapped key of an encrypted
    /// recording (crypto-erasure, ADR-0035).
    pub const CRYPTO_ERASED: &str = "crypto_erased";
    /// The factors deleted from a disabled account, comma separated
    /// (`password`, `totp`, `webauthn`; ADR-0033).
    pub const FACTORS: &str = "factors";
    /// Why an account was erased: `command` or `retention` (ADR-0033).
    pub const ORIGIN: &str = "origin";

    /// Past instant an answer is about, Unix seconds (ADR-0040).
    pub const AT: &str = "at";
    /// Accesses in an answer about the past (ADR-0040).
    pub const RESULTS: &str = "results";
    /// SHA-256 of the pinned SSH host key of a resource (uncompressed SEC1
    /// point); absent: not served in SSH.
    pub const SSH_HOST_SHA256: &str = "ssh_host_sha256";
    /// Rows of the history of the rights deleted by the retention.
    pub const PURGED_HISTORY: &str = "purged_history";

    /// Identifier of a vault (ADR-0038).
    pub const VAULT_ID: &str = "vault_id";
    /// A sheet of the vault, its identifier.
    pub const SHEET_ID: &str = "sheet_id";
    /// Number of the version of a sheet in use.
    pub const SHEET_VERSION: &str = "sheet_version";
    /// Number of the version that a rotation puts into use.
    pub const NEXT_VERSION: &str = "next_version";
    /// How a password is rotated: `active-directory`, `linux` or `none`.
    pub const METHOD: &str = "method";
    /// What the custodians give their shares for (`unseal`, `rekey`,
    /// `rekey-confirm`, `rotate`).
    pub const PURPOSE: &str = "purpose";
    /// Shares given so far (their number, never a share).
    pub const SHARES_GIVEN: &str = "shares_given";
    /// Shares made.
    pub const SHARES: &str = "shares";
    /// Shares needed.
    pub const THRESHOLD: &str = "threshold";
    /// Whether the vault was initialised again before its first unsealing.
    pub const RESTART: &str = "restart";
    /// Whether the vault was open.
    pub const WAS_OPEN: &str = "was_open";
    /// Sheets checked.
    pub const SHEETS: &str = "sheets";
    /// Versions opened by a check.
    pub const VERSIONS: &str = "versions";
    /// Sheets found altered by a check.
    pub const ALTERED: &str = "altered";
    /// Identifier of a client of the vault, core or agent.
    pub const PEER_ID: &str = "peer_id";
    /// SHA-256 of the public envelope key of an agent.
    pub const ENVELOPE_SHA256: &str = "envelope_sha256";
    /// Version of a set of grant keys.
    pub const GRANT_SET_VERSION: &str = "grant_set_version";
    /// Fingerprint of a set of grant keys.
    pub const GRANT_SET_SHA256: &str = "grant_set_sha256";

    /// Who keeps the password of a target account: `local` (the gateways) or
    /// `vault`.
    pub const CUSTODY: &str = "custody";
    /// How the request of an agent came to the vault: `direct` or
    /// `relayed` by the core `peer_id`.
    pub const PATH: &str = "path";
    /// Where a released secret may be presented: `host:port`, comma
    /// separated; ends with `…` when some are left out.
    pub const DESTINATIONS: &str = "destinations";

    /// A campaign of review of the rights (ADR-0040, section 10).
    pub const CAMPAIGN_ID: &str = "campaign_id";
    /// Rights a campaign, or a record, is about.
    pub const REVIEWED_RIGHTS: &str = "reviewed_rights";
    /// Rights of a campaign nobody decided on yet.
    pub const UNDECIDED: &str = "undecided";
    /// Rights of a campaign its reviewers confirmed.
    pub const CONFIRMED: &str = "confirmed";
    /// Rights of a campaign its reviewers withdrew.
    pub const WITHDRAWN: &str = "withdrawn";
    /// Rights of a campaign suspended at its deadline.
    pub const EXPIRED: &str = "expired";
    /// Rights of a campaign left at its deadline to the last
    /// administrators who have one.
    pub const SPARED: &str = "spared";
    /// Rights of a campaign nobody answered about, kept at its deadline.
    pub const KEPT: &str = "kept";
    /// Whether a campaign keeps, at its deadline, the rights nobody
    /// answered about.
    pub const KEEP_UNANSWERED: &str = "keep_unanswered";
    /// The permissions of a role given in part, comma separated; absent:
    /// the whole role (ADR-0057).
    pub const PERMISSIONS: &str = "permissions";
    /// Campaigns deleted by the retention.
    pub const PURGED_REVIEWS: &str = "purged_reviews";
    /// Emergency accesses purged, with their reviews (ADR-0039).
    pub const PURGED_EMERGENCIES: &str = "purged_emergencies";

    /// Name of a SCIM client (`scim.*`, ADR-0040).
    pub const SCIM_CLIENT: &str = "scim_client";
    /// Name of a group at its identity provider.
    pub const SCIM_GROUP: &str = "scim_group";
    /// People who lost their account or a group in 24 hours.
    pub const DEPARTURES: &str = "departures";
    /// How many of them are admitted, or added to that number.
    pub const DEPARTURES_LIMIT: &str = "departures_limit";
    /// Networks a SCIM client may call from, or an agent opens its SSH
    /// sessions from, comma separated.
    pub const ADDRESSES: &str = "addresses";
    /// An alert destination (`alert.*`, `alert_destination.*`, ADR-0066);
    /// its name is in `destination`.
    pub const ALERT_DESTINATION: &str = "alert_destination";
    /// What an alert destination hears about, comma separated.
    pub const TOPICS: &str = "topics";
    /// Whether its messages say who and where.
    pub const WITH_NAMES: &str = "with_names";
    /// How many accesses a record counts.
    pub const COUNT: &str = "count";
    /// Whether it receives anything.
    pub const ENABLED: &str = "enabled";
    /// How many machines a reading of a directory found (ADR-0067).
    pub const MACHINES: &str = "machines";
    /// How many privileged accounts it found.
    pub const PRIVILEGED_ACCOUNTS: &str = "privileged_accounts";

    /// Whether the people of a revoked SCIM client go back to what their
    /// provider asserts at their logins.
    pub const RELEASED: &str = "released";

    /// An application that trusts Ostena (`federation.*`, ADR-0047): its
    /// `client_id`.
    pub const FEDERATION_CLIENT: &str = "federation_client";
    /// What changed of it: `added`, `secret`, `removed`.
    pub const FEDERATION_CHANGE: &str = "federation_change";
    /// The addresses it gets its codes at, space separated.
    pub const REDIRECT_URIS: &str = "redirect_uris";
    /// Whether it must prove that it made the request (PKCE).
    pub const PKCE_REQUIRED: &str = "pkce_required";

    /// The settings of a resource that changed (`resource.changed`), space
    /// separated.
    pub const CHANGED_SETTINGS: &str = "changed_settings";
    /// What a reader of the journal asked for (`audit.journal_read`): the
    /// topic, `changes` for every change of the administration.
    pub const TOPIC: &str = "topic";
    /// The text they looked for; it may name anyone.
    pub const LOOKED_FOR: &str = "looked_for";
    /// Version of the software an update installs (ADR-0063).
    pub const RELEASE: &str = "release";
    /// Whether an update waits for no session to be open.
    pub const WHEN_IDLE: &str = "when_idle";

    /// Every name above.
    pub const ALL: &[&str] = &[
        RELEASE,
        WHEN_IDLE,
        CHANGED_SETTINGS,
        TOPIC,
        LOOKED_FOR,
        FEDERATION_CLIENT,
        FEDERATION_CHANGE,
        REDIRECT_URIS,
        PKCE_REQUIRED,
        CAMPAIGN_ID,
        REVIEWED_RIGHTS,
        UNDECIDED,
        CONFIRMED,
        WITHDRAWN,
        EXPIRED,
        SPARED,
        KEPT,
        KEEP_UNANSWERED,
        PERMISSIONS,
        PURGED_REVIEWS,
        PURGED_EMERGENCIES,
        SCIM_CLIENT,
        SCIM_GROUP,
        DEPARTURES,
        DEPARTURES_LIMIT,
        ADDRESSES,
        RELEASED,
        HEAD_HASH,
        STAMPED_AT,
        POLICY,
        DESTINATION,
        AGENT_ID,
        GROUP_ID,
        ENROLLMENT_ID,
        SERIAL,
        FINGERPRINT,
        NOT_AFTER,
        KID,
        P256_PUBLIC,
        HYBRID_PUBLIC[0],
        HYBRID_PUBLIC[1],
        HYBRID_PUBLIC[2],
        HYBRID_PUBLIC[3],
        HYBRID_PUBLIC[4],
        HYBRID_PUBLIC[5],
        HYBRID_PUBLIC[6],
        HYBRID_PUBLIC[7],
        PEER_ADDR,
        CODE,
        REASON,
        LOST_COUNT,
        FIRST_SEQ,
        LAST_SEQ,
        HEAD_NO,
        HEARTBEAT_SECS,
        SCHEMA_VERSION,
        VERSION,
        OPTION,
        CLOSED_TUNNELS,
        FAILURES,
        BURNED,
        EXPIRES_AT,
        AGENT_VERSION,
        MIGRATIONS,
        FIRST_MS,
        LAST_MS,
        HEAD_COUNT,
        USER_ID,
        LOGIN_SESSION,
        RESOURCE_ID,
        ACCOUNT_ID,
        RIGHT_ID,
        ACCESS_SESSION,
        JTI,
        NAME,
        DISPLAY_NAME,
        RESOURCE,
        ACCOUNT,
        PROTOCOL,
        HOST,
        PORT,
        CERTIFICATE_SHA256,
        CLIENT_ADDR,
        CLIENT_PORT,
        PEER_PORT,
        NAMES,
        MAX_SESSION_SECS,
        MAX_FILE_MIB,
        VALID_UNTIL,
        HOST_NAMES,
        POLICY_VERSION,
        BYTES_TO_TARGET,
        BYTES_FROM_TARGET,
        NOTIFIED_AGENTS,
        REVOKED_SESSIONS,
        ADVICE,
        HMAC,
        LOCKED_UNTIL,
        SHA256,
        SIZE,
        EVENTS,
        INVALID_UTF8,
        OUTPUT_BYTES,
        COMMAND_HMAC,
        QUERY_HMAC,
        PASSAGES,
        LENGTH,
        COMPLETE,
        IMMUTABLE,
        FORMAT,
        SEGMENT,
        FINAL,
        CHANNEL,
        ROLE,
        SOURCE,
        FUNCTIONS,
        RIGHTS,
        TRANSFER,
        REQUEST,
        IDENTITY_SOURCE,
        USER_GROUP,
        DIRECTORY_DN,
        SERVER,
        USERS_SEEN,
        USERS_CREATED,
        USERS_UPDATED,
        USERS_DISABLED,
        DURATION_MS,
        PDP_VERSION,
        RULE_ID,
        PREVIOUS_VERSION,
        RULES,
        COMPILE_MICROS,
        RESTRICTED_BY,
        ACCOUNT_GROUP_ID,
        ACCOUNT_GROUP,
        USER_GROUP_ID,
        EFFECT,
        PROTOCOLS,
        ROLES,
        ROUTE,
        AUTH_METHOD,
        PRINCIPAL,
        SIGNATURE_ALGORITHM,
        SECOND_FACTOR,
        AUTHENTICATOR_ID,
        DEVICE_REQUEST,
        ENCTYPE,
        RDP_PORT,
        RDP_MODE,
        RDP_TARGET_NAME,
        FARM_MEMBER,
        LOAD_BALANCE_INFO,
        REMOTE_APP,
        TARGET_ENDS_SESSIONS,
        REDIRECTED_TO,
        REDIRECTED_TO_DECLARED,
        DOOR,
        TTL_SECS,
        RDP_FILE_MODE,
        VNC_PORT,
        VNC_SECURITY,
        VNC_TARGET_NAME,
        VNC_LEGACY,
        VNC_AUTH,
        VNC_CERTIFICATE_SHA256,
        WEB_ORIGINS,
        WEB_MODE,
        WEB_TRUST,
        WEB_PATHS,
        WEB_TLS12,
        WEB_AUTH,
        WEB_HOST,
        RETENTION_DAYS,
        EPOCH,
        PURGED_BEFORE,
        PURGED_SESSIONS,
        PURGED_GRANTS,
        PURGED_LOGIN_SESSIONS,
        PURGED_ACCESS_REQUESTS,
        ACCESS_REQUEST,
        VALID_FROM,
        DURATION_SECS,
        REASON_HMAC,
        MESSAGE,
        APPROVALS,
        APPROVALS_REQUIRED,
        EARLIER_APPROVERS,
        CHECKOUT,
        APPROVERS,
        BACKUP_ID,
        BACKUP_TIME,
        TICKET_REQUIRED,
        SUPERVISED,
        TICKET_LENGTH,
        TICKET_HMAC,
        TICKET_CHECK,
        EMERGENCY_ACCESS,
        EMERGENCY_SECS,
        REVIEW_DUE_AT,
        NOTICES,
        VERDICT,
        DEADLINE_AT,
        REFUSED,
        NAME_HMAC,
        ENCRYPTED,
        RECORDING_KID,
        CRYPTO_ERASED,
        FACTORS,
        ORIGIN,
        AT,
        RESULTS,
        SSH_HOST_SHA256,
        PURGED_HISTORY,
        VAULT_ID,
        SHEET_ID,
        SHEET_VERSION,
        NEXT_VERSION,
        METHOD,
        PURPOSE,
        SHARES_GIVEN,
        SHARES,
        THRESHOLD,
        RESTART,
        WAS_OPEN,
        SHEETS,
        VERSIONS,
        ALTERED,
        PEER_ID,
        ENVELOPE_SHA256,
        GRANT_SET_VERSION,
        GRANT_SET_SHA256,
        PATH,
        DESTINATIONS,
        CUSTODY,
    ];
}

/// An audit event before it gets its place in a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub(crate) kind: EventKind,
    outcome: Outcome,
    pub(crate) actor_kind: ActorKind,
    pub(crate) actor: String,
    pub(crate) fields: Vec<Field>,
}

impl Event {
    /// A new event without fields.
    pub fn new(
        kind: EventKind,
        outcome: Outcome,
        actor_kind: ActorKind,
        actor: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            outcome,
            actor_kind,
            actor: actor.into(),
            fields: Vec::new(),
        }
    }

    /// The kind of event.
    pub fn kind(&self) -> EventKind {
        self.kind
    }

    fn with(mut self, name: &'static str, value: Value) -> Self {
        self.fields.push(Field {
            name: name.to_owned(),
            value,
        });
        self
    }

    /// Adds a text field.
    #[must_use]
    pub fn text(self, name: &'static str, value: impl Into<String>) -> Self {
        self.with(name, Value::Text(value.into()))
    }

    /// Adds an integer field.
    #[must_use]
    pub fn u64(self, name: &'static str, value: u64) -> Self {
        self.with(name, Value::U64(value))
    }

    /// Adds a bytes field.
    #[must_use]
    pub fn bytes(self, name: &'static str, value: impl Into<Vec<u8>>) -> Self {
        self.with(name, Value::Bytes(value.into()))
    }

    /// Adds a UUID field.
    #[must_use]
    pub fn uuid(self, name: &'static str, value: [u8; 16]) -> Self {
        self.with(name, Value::Uuid(value))
    }

    /// Adds a boolean field.
    #[must_use]
    pub fn bool(self, name: &'static str, value: bool) -> Self {
        self.with(name, Value::Bool(value))
    }

    /// The record of this event at position `seq`, after the record whose
    /// hash is `prev_hash`. Fields are sorted by name.
    ///
    /// # Errors
    ///
    /// [`AuditError::MalformedRecord`] for a duplicate field or any broken
    /// rule of the format (checked by encoding it).
    pub fn into_record(
        self,
        chain_id: ChainId,
        seq: u64,
        prev_hash: Digest,
        time_ms: u64,
    ) -> Result<Record, AuditError> {
        let mut fields = self.fields;
        fields.sort_by(|a, b| a.name.cmp(&b.name));
        if fields.windows(2).any(|w| w[0].name == w[1].name) {
            return Err(AuditError::MalformedRecord("champ en double"));
        }
        let record = Record {
            chain_id,
            seq,
            prev_hash,
            time_ms,
            outcome: self.outcome,
            actor_kind: self.actor_kind,
            actor: self.actor,
            event: self.kind.name().to_owned(),
            fields,
        };
        record.encode()?;
        Ok(record)
    }
}

/// The tip of a chain: what the writer needs to append the next record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainTip {
    /// The chain.
    pub chain_id: ChainId,
    /// Last written seq, 0 for an empty chain.
    pub seq: u64,
    /// Hash of the last record, [`ZERO_DIGEST`] for an empty chain.
    pub hash: Digest,
}

/// A record appended by [`ChainTip::append`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appended {
    /// Its seq.
    pub seq: u64,
    /// Its canonical encoding, to store as is.
    pub body: Vec<u8>,
    /// Its hash, the new tip.
    pub hash: Digest,
}

impl ChainTip {
    /// The tip of a new, empty chain.
    pub const fn empty(chain_id: ChainId) -> Self {
        Self {
            chain_id,
            seq: 0,
            hash: ZERO_DIGEST,
        }
    }

    /// Encodes `event` as the next record and advances the tip. The tip is
    /// unchanged on error.
    ///
    /// # Errors
    ///
    /// [`AuditError::MalformedRecord`] if the event breaks a rule of the
    /// format, if it holds the name of a person, or another personal text,
    /// in place of a reference ([`crate::names`]), or if the chain is full.
    pub fn append(&mut self, event: Event, time_ms: u64) -> Result<Appended, AuditError> {
        if event.is_clear() {
            return Err(AuditError::MalformedRecord(
                "texte personnel en clair (ADR-0036)",
            ));
        }
        self.append_clear(event, time_ms)
    }

    /// [`ChainTip::append`] as before ADR-0036, personal texts in clear: for
    /// a schema that has no table of names (its migration reverted), and to
    /// make old chains in tests.
    ///
    /// # Errors
    ///
    /// As [`ChainTip::append`], personal texts aside.
    pub fn append_clear(&mut self, event: Event, time_ms: u64) -> Result<Appended, AuditError> {
        let seq = self
            .seq
            .checked_add(1)
            .ok_or(AuditError::MalformedRecord("chaîne pleine"))?;
        let body = event
            .into_record(self.chain_id, seq, self.hash, time_ms)?
            .encode()?;
        let hash = record_hash(&body);
        self.seq = seq;
        self.hash = hash;
        Ok(Appended { seq, body, hash })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_names_are_unique_and_well_formed() {
        let mut names: Vec<&str> = EventKind::ALL.iter().map(|k| k.name()).collect();
        assert_eq!(names.len(), 260);
        for name in &names {
            assert!(
                (3..=64).contains(&name.len())
                    && name
                        .bytes()
                        .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.')),
                "{name}"
            );
            assert!(name.contains('.'), "{name} has a domain");
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), EventKind::ALL.len(), "duplicate event name");
    }

    #[test]
    fn field_names_are_valid_unique_and_never_redacted() {
        let mut names = field::ALL.to_vec();
        names.extend(crate::timestamp::TOKEN_FIELDS);
        for name in &names {
            assert!(crate::record::is_field_name(name.as_bytes()), "{name}");
            assert!(
                !ostena_common::logging::is_sensitive_field(name),
                "{name} would be redacted in the logs"
            );
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(
            names.len(),
            field::ALL.len() + crate::timestamp::TOKEN_FIELDS.len()
        );
    }

    #[test]
    fn builder_sorts_fields_and_refuses_duplicates() {
        let chain = ChainId::from_bytes([7; 16]);
        let record = Event::new(
            EventKind::AgentRevoked,
            Outcome::Success,
            ActorKind::Admin,
            "alice",
        )
        .uuid(field::AGENT_ID, [1; 16])
        .text(field::REASON, "poste perdu")
        .u64(field::CLOSED_TUNNELS, 2)
        .into_record(chain, 1, ZERO_DIGEST, 1)
        .unwrap();
        let names: Vec<&str> = record.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["agent_id", "closed_tunnels", "reason"]);
        assert_eq!(record.field("closed_tunnels"), Some(&Value::U64(2)));
        assert_eq!(record.field("absent"), None);

        let duplicate = Event::new(
            EventKind::CoreStarted,
            Outcome::Success,
            ActorKind::Core,
            "",
        )
        .u64(field::VERSION, 1)
        .u64(field::VERSION, 2)
        .into_record(chain, 1, ZERO_DIGEST, 1);
        assert_eq!(
            duplicate,
            Err(AuditError::MalformedRecord("champ en double"))
        );
    }

    #[test]
    fn tip_advances_only_on_success() {
        let mut tip = ChainTip::empty(ChainId::from_bytes([1; 16]));
        let first = tip
            .append(
                Event::new(
                    EventKind::AuditChainStarted,
                    Outcome::Success,
                    ActorKind::Core,
                    "core",
                ),
                10,
            )
            .unwrap();
        assert_eq!((first.seq, tip.seq, tip.hash), (1, 1, first.hash));
        assert_eq!(first.hash, record_hash(&first.body));
        let bad = Event::new(
            EventKind::CoreStarted,
            Outcome::Success,
            ActorKind::Core,
            "a\nb",
        );
        assert!(tip.append(bad, 11).is_err());
        assert_eq!(tip.seq, 1);
        let second = tip
            .append(
                Event::new(
                    EventKind::CoreStarted,
                    Outcome::Success,
                    ActorKind::Core,
                    "core",
                ),
                12,
            )
            .unwrap();
        let decoded = Record::decode(&second.body).unwrap();
        assert_eq!((decoded.seq, decoded.prev_hash), (2, first.hash));
    }
}
