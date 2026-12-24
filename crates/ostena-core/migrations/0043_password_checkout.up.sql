-- Passwords of the vault shown to a person (ADR-0038, section 13): the
-- request, its approvals by others, and what became of it. Never the
-- password, nor the envelope that holds it: the core cannot read either.

CREATE TABLE password_checkout (
    id                 uuid     PRIMARY KEY,
    user_id            uuid     NOT NULL REFERENCES app_user (id) ON DELETE CASCADE,
    account_id         uuid     NOT NULL REFERENCES target_account (id),
    reason             text     NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 10 AND 500
                                                AND char_length(reason) <= 500),
    ticket             text     CHECK (ticket ~ '^[A-Za-z0-9._:/-]{1,64}$'),
    approvals_required smallint NOT NULL CHECK (approvals_required BETWEEN 1 AND 2),
    state              text     NOT NULL DEFAULT 'pending'
                                CHECK (state IN ('pending', 'approved', 'denied', 'cancelled',
                                                 'expired', 'shown')),
    -- Clock of the core, Unix seconds, as every instant below.
    created_at         bigint   NOT NULL CHECK (created_at > 0),
    -- To be decided before, then, once approved, to be shown before.
    expires_at         bigint   NOT NULL,
    denied_by          uuid     REFERENCES app_user (id),
    denial_reason      text     CHECK (char_length(btrim(denial_reason)) BETWEEN 10 AND 500
                                       AND char_length(denial_reason) <= 500),
    -- The end of the request: denied, cancelled, expired or shown.
    ended_at           bigint,
    -- The last order signed for the vault.
    ordered_at         bigint,
    -- What the vault answered: its sheet, the version shown and when it is
    -- changed.
    sheet_id           uuid,
    sheet_version      integer  CHECK (sheet_version > 0),
    rotates_at         bigint,
    CHECK (expires_at > created_at),
    CHECK (denied_by <> user_id),
    CHECK ((state = 'denied') = (denied_by IS NOT NULL)
           AND (state = 'denied') = (denial_reason IS NOT NULL)),
    CHECK ((state IN ('pending', 'approved')) = (ended_at IS NULL)),
    CHECK (state <> 'shown' OR ordered_at IS NOT NULL),
    CHECK ((sheet_id IS NULL) = (sheet_version IS NULL)
           AND (sheet_id IS NULL) = (rotates_at IS NULL)
           AND (sheet_id IS NOT NULL) = (state = 'shown'))
);

-- One request at a time for a person and an account.
CREATE UNIQUE INDEX password_checkout_open ON password_checkout (user_id, account_id)
    WHERE state IN ('pending', 'approved');
CREATE INDEX password_checkout_user ON password_checkout (user_id, created_at DESC);
CREATE INDEX password_checkout_due ON password_checkout (expires_at)
    WHERE state IN ('pending', 'approved');
CREATE INDEX password_checkout_ended ON password_checkout (ended_at) WHERE ended_at IS NOT NULL;
CREATE INDEX password_checkout_account ON password_checkout (account_id);
CREATE INDEX password_checkout_denier ON password_checkout (denied_by)
    WHERE denied_by IS NOT NULL;

CREATE TABLE password_checkout_approval (
    checkout_id uuid   NOT NULL REFERENCES password_checkout (id) ON DELETE CASCADE,
    -- Copied from the request, so that the database refuses by itself an
    -- approval by whoever asked.
    user_id     uuid   NOT NULL,
    approver_id uuid   NOT NULL REFERENCES app_user (id),
    approved_at bigint NOT NULL CHECK (approved_at > 0),
    reason      text   CHECK (char_length(btrim(reason)) BETWEEN 10 AND 500
                              AND char_length(reason) <= 500),
    PRIMARY KEY (checkout_id, approver_id),
    CHECK (approver_id <> user_id)
);

CREATE INDEX password_checkout_approval_approver ON password_checkout_approval (approver_id);

-- An approval names the person who asked, is given to a pending request,
-- by an active holder of the role `policy`.
CREATE FUNCTION password_checkout_approval_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.password_checkout c
                    WHERE c.id = NEW.checkout_id AND c.user_id = NEW.user_id
                      AND c.state = 'pending')
       OR NOT EXISTS (SELECT 1 FROM public.app_user u
                        JOIN public.user_role r ON r.user_id = u.id AND r.role = 'policy'
                       WHERE u.id = NEW.approver_id AND u.state = 'active') THEN
        RAISE EXCEPTION 'password_checkout_approval % : refused', NEW.checkout_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER password_checkout_approval_guard BEFORE INSERT ON password_checkout_approval
    FOR EACH ROW EXECUTE FUNCTION password_checkout_approval_guard();

-- Whatever the core does: a request is born pending; it is approved, then
-- shown, only with enough approvals by people who still may give them; what
-- is ended stays so.
CREATE FUNCTION password_checkout_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    erased_text CONSTANT text := 'motif effacé avec le compte';
    counted integer;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' OR NEW.ordered_at IS NOT NULL THEN
            RAISE EXCEPTION 'password_checkout % : born pending', NEW.id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.state <> OLD.state
       AND (OLD.state, NEW.state) NOT IN (('pending', 'approved'), ('pending', 'denied'),
                                          ('pending', 'cancelled'), ('pending', 'expired'),
                                          ('approved', 'cancelled'), ('approved', 'expired'),
                                          ('approved', 'shown'))
       OR NEW.approvals_required < OLD.approvals_required
       OR (NEW.reason <> OLD.reason AND NEW.reason <> erased_text)
       OR (OLD.denial_reason IS NOT NULL AND NEW.denial_reason IS DISTINCT FROM OLD.denial_reason
           AND NEW.denial_reason IS DISTINCT FROM erased_text)
       OR (NEW.ticket IS NOT NULL AND NEW.ticket IS DISTINCT FROM OLD.ticket)
       OR (OLD.ended_at IS NOT NULL
           AND (NEW.ended_at, NEW.denied_by, NEW.ordered_at, NEW.sheet_id, NEW.sheet_version,
                NEW.rotates_at)
               IS DISTINCT FROM (OLD.ended_at, OLD.denied_by, OLD.ordered_at, OLD.sheet_id,
                                 OLD.sheet_version, OLD.rotates_at)) THEN
        RAISE EXCEPTION 'password_checkout % : what is written stays', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.state = 'approved' AND OLD.state = 'pending')
       OR NEW.ordered_at IS DISTINCT FROM OLD.ordered_at THEN
        SELECT count(*) INTO counted
          FROM public.password_checkout_approval a
          JOIN public.app_user u ON u.id = a.approver_id AND u.state = 'active'
          JOIN public.user_role r ON r.user_id = u.id AND r.role = 'policy'
         WHERE a.checkout_id = NEW.id;
        IF counted < NEW.approvals_required THEN
            RAISE EXCEPTION 'password_checkout % : approvals missing', NEW.id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER password_checkout_guard BEFORE INSERT OR UPDATE ON password_checkout
    FOR EACH ROW EXECUTE FUNCTION password_checkout_guard();

-- The service (ADR-0011, roles): it cannot change who, what nor when.
GRANT SELECT, INSERT, DELETE ON password_checkout TO ostena_app;
GRANT UPDATE (reason, ticket, approvals_required, state, expires_at, denied_by, denial_reason,
              ended_at, ordered_at, sheet_id, sheet_version, rotates_at)
    ON password_checkout TO ostena_app;
GRANT SELECT, INSERT ON password_checkout_approval TO ostena_app;
GRANT UPDATE (reason) ON password_checkout_approval TO ostena_app;
