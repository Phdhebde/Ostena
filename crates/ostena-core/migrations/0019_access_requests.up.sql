-- Access requests and their approval (ADR-0031, § 8, PR 5).
--
-- A user asks for an account, a protocol and a range, with a reason, when
-- the decision point would refuse out of the window (POL-E007) or for
-- lack of a rule (POL-E001), never against a refusal (POL-E002). A second
-- account with the role `policy`, never the requester, approves or denies
-- it; the approval creates, in the same transaction, an allowing rule on
-- the user and the account for the range, which names the request. A
-- request not decided expires after `core.approval.request_ttl_secs`.
-- Times are Unix seconds, as the validity of the rules.

CREATE TABLE access_request (
    id              uuid     PRIMARY KEY,
    requester_id    uuid     NOT NULL REFERENCES app_user (id),
    account_id      uuid     NOT NULL REFERENCES target_account (id),
    protocol        text     NOT NULL CHECK (protocol IN ('ssh', 'rdp', 'vnc', 'web')),
    -- Same names as the functions of the rules (migration 11).
    functions       text[]   NOT NULL DEFAULT '{}'
                             CHECK (functions <@ ARRAY['transfer', 'port-forwarding',
                                                       'agent-forwarding', 'x11-forwarding']::text[]
                                    AND cardinality(functions) <= 4),
    -- NULL: the range starts at the approval.
    starts_at       bigint   CHECK (starts_at > 0),
    duration_secs   integer  NOT NULL CHECK (duration_secs BETWEEN 900 AND 43200),
    reason          text     NOT NULL
                             CHECK (char_length(btrim(reason)) BETWEEN 10 AND 500
                                    AND char_length(reason) <= 500),
    -- What the decision point answered when it was asked.
    basis           text     NOT NULL CHECK (basis IN ('outside_window', 'no_rule')),
    state           text     NOT NULL DEFAULT 'pending'
                             CHECK (state IN ('pending', 'approved', 'denied', 'expired',
                                              'cancelled')),
    created_at      bigint   NOT NULL,
    expires_at      bigint   NOT NULL,
    decided_by      uuid     REFERENCES app_user (id),
    decided_at      bigint,
    decision_reason text     CHECK (char_length(btrim(decision_reason)) BETWEEN 10 AND 500
                                    AND char_length(decision_reason) <= 500),
    -- Expiry or withdrawal.
    ended_at        bigint,
    CHECK (expires_at > created_at),
    -- Never the requester (ADR-0031, § 8).
    CHECK (decided_by IS NULL OR decided_by <> requester_id),
    CHECK ((state IN ('approved', 'denied')) = (decided_by IS NOT NULL)),
    CHECK ((decided_by IS NULL) = (decided_at IS NULL)),
    CHECK (state <> 'denied' OR decision_reason IS NOT NULL),
    CHECK ((state IN ('expired', 'cancelled')) = (ended_at IS NOT NULL))
);

CREATE INDEX access_request_pending ON access_request (expires_at) WHERE state = 'pending';
CREATE INDEX access_request_requester ON access_request (requester_id, created_at DESC);

-- The rule an approval created names its request, once.
ALTER TABLE access_rule
    ADD COLUMN request_id uuid UNIQUE REFERENCES access_request (id),
    ADD CONSTRAINT access_rule_request_allows
        CHECK (request_id IS NULL OR (effect = 'allow' AND user_id IS NOT NULL
                                      AND account_id IS NOT NULL));

-- The service (ADR-0011, roles): requests are created, then decided,
-- expired or withdrawn once; never deleted.
GRANT SELECT, INSERT ON access_request TO ostena_app;
GRANT UPDATE (state, decided_by, decided_at, decision_reason, ended_at) ON access_request
    TO ostena_app;
