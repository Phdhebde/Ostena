-- One or two approvals, ticket numbers, and requests for the functions of
-- the desktops and of the web applications (ADR-0039).
--
-- What an access requires is a setting of its own, apart from the rules: a
-- request may be made without any rule. It applies to everything, to a
-- resource or to a group of accounts; the strictest one that applies wins.
-- The decision point never reads it: no trigger raises the version of the
-- policy.

CREATE TABLE approval_requirement (
    id               uuid        PRIMARY KEY,
    -- Neither: every request.
    resource_id      uuid        UNIQUE REFERENCES resource (id),
    account_group_id uuid        UNIQUE REFERENCES account_group (id),
    approvals        smallint    NOT NULL CHECK (approvals BETWEEN 1 AND 2),
    ticket_required  boolean     NOT NULL,
    set_by           text        NOT NULL CHECK (char_length(set_by) BETWEEN 1 AND 128),
    set_at           timestamptz NOT NULL DEFAULT now(),
    CHECK (resource_id IS NULL OR account_group_id IS NULL),
    -- One approval without ticket is the default: the row is removed.
    CHECK (approvals > 1 OR ticket_required)
);

CREATE UNIQUE INDEX approval_requirement_everything ON approval_requirement ((true))
    WHERE resource_id IS NULL AND account_group_id IS NULL;

ALTER TABLE access_request
    DROP CONSTRAINT access_request_functions_check,
    -- Same names as the functions of the rules (migration 33); the core
    -- checks them against the protocol.
    ADD CONSTRAINT access_request_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding', 'upload', 'download', 'write',
                                  'clipboard-to-target', 'clipboard-from-target',
                                  'drive-redirection']::text[]
               AND cardinality(functions) <= 10),
    -- Set at the creation, then only raised.
    ADD COLUMN approvals_required smallint NOT NULL DEFAULT 1
        CHECK (approvals_required BETWEEN 1 AND 2),
    -- As the core accepted it, under a format of `core.approval`.
    ADD COLUMN ticket text CHECK (ticket ~ '^[A-Za-z0-9._:/-]{1,64}$'),
    ADD CONSTRAINT access_request_id_requester UNIQUE (id, requester_id);

-- The approvals of a request, the last one included; they go with it.
CREATE TABLE access_request_approval (
    request_id   uuid   NOT NULL,
    -- Of the request, for the check below.
    requester_id uuid   NOT NULL,
    approver_id  uuid   NOT NULL REFERENCES app_user (id),
    approved_at  bigint NOT NULL,
    reason       text   CHECK (char_length(btrim(reason)) BETWEEN 10 AND 500
                               AND char_length(reason) <= 500),
    -- A person approves once.
    PRIMARY KEY (request_id, approver_id),
    FOREIGN KEY (request_id, requester_id) REFERENCES access_request (id, requester_id)
        ON DELETE CASCADE,
    -- Never the requester.
    CHECK (approver_id <> requester_id)
);

CREATE INDEX access_request_approval_approver ON access_request_approval (approver_id);

-- The requests already approved, each by one person.
INSERT INTO access_request_approval (request_id, requester_id, approver_id, approved_at, reason)
SELECT id, requester_id, decided_by, decided_at, decision_reason
  FROM access_request WHERE state = 'approved';

-- Whatever the core does: the number required never goes down, and a
-- request becomes approved only with that many approvals of active holders
-- of the role `policy`, the one who decides among them.
CREATE FUNCTION access_request_approvals() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    given bigint;
    decider boolean;
BEGIN
    IF NEW.approvals_required < OLD.approvals_required THEN
        RAISE EXCEPTION 'access_request % : the approvals required are never lowered', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.state = 'approved' AND OLD.state <> 'approved' THEN
        SELECT count(*), COALESCE(bool_or(a.approver_id = NEW.decided_by), false)
          INTO given, decider
          FROM public.access_request_approval a
          JOIN public.app_user u ON u.id = a.approver_id AND u.state = 'active'
          JOIN public.user_role r ON r.user_id = u.id AND r.role = 'policy'
         WHERE a.request_id = OLD.id;
        IF given < NEW.approvals_required OR NOT decider THEN
            RAISE EXCEPTION 'access_request % : approvals missing', OLD.id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_request_approvals BEFORE UPDATE OF state, approvals_required
    ON access_request FOR EACH ROW EXECUTE FUNCTION access_request_approvals();

-- The ticket of a request only ever goes, with its erased requester; the
-- reason of an approval is only replaced, for an erased requester or
-- approver (as migration 31 for the reason of the request).
CREATE FUNCTION access_request_ticket() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.ticket IS NOT NULL
       OR NOT EXISTS (SELECT 1 FROM public.app_user u
                       WHERE u.id = OLD.requester_id AND u.erased_at IS NOT NULL) THEN
        RAISE EXCEPTION 'access_request % : the ticket only goes with its account', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_request_ticket BEFORE UPDATE OF ticket ON access_request
    FOR EACH ROW EXECUTE FUNCTION access_request_ticket();

CREATE FUNCTION access_request_approval_reason() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.reason IS DISTINCT FROM 'motif effacé avec le compte'
       OR NOT EXISTS (SELECT 1 FROM public.app_user u
                       WHERE u.id IN (OLD.requester_id, OLD.approver_id)
                         AND u.erased_at IS NOT NULL) THEN
        RAISE EXCEPTION 'access_request_approval % : the reason only goes with its account',
            OLD.request_id USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_request_approval_reason BEFORE UPDATE ON access_request_approval
    FOR EACH ROW EXECUTE FUNCTION access_request_approval_reason();

-- Migration 31, and every approver of the request a held session was opened
-- under.
CREATE OR REPLACE FUNCTION account_held(uuid) RETURNS boolean LANGUAGE sql STABLE
    SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.retention_hold h
          JOIN public.access_session s ON s.id = h.session_id
          JOIN public.access_grant g ON g.jti = s.jti
          JOIN public.login_session l ON l.id = g.login_session_id
          LEFT JOIN public.access_rule r ON r.id = g.rule_id
          LEFT JOIN public.access_request q ON q.id = r.request_id
         WHERE l.user_id = $1 OR q.decided_by = $1
            OR EXISTS (SELECT 1 FROM public.access_request_approval a
                        WHERE a.request_id = q.id AND a.approver_id = $1))
$$;

-- The service (ADR-0011, roles). The approvals are deleted by the cascade
-- only.
GRANT SELECT, INSERT, DELETE ON approval_requirement TO ostena_app;
GRANT UPDATE (approvals, ticket_required, set_by, set_at) ON approval_requirement TO ostena_app;
GRANT SELECT, INSERT ON access_request_approval TO ostena_app;
GRANT UPDATE (reason) ON access_request_approval TO ostena_app;
GRANT UPDATE (approvals_required, ticket) ON access_request TO ostena_app;
