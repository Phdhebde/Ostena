REVOKE UPDATE (permissions, valid_until, user_group_id, account_group_id, granted_by)
    ON user_role FROM ostena_app;

-- Back to whole roles: a part of a role goes away rather than become whole.
DELETE FROM user_role WHERE permissions IS NOT NULL OR valid_until IS NOT NULL;

CREATE OR REPLACE FUNCTION access_request_approvals() RETURNS trigger LANGUAGE plpgsql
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

CREATE OR REPLACE FUNCTION password_checkout_approval_guard() RETURNS trigger LANGUAGE plpgsql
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

CREATE OR REPLACE FUNCTION password_checkout_guard() RETURNS trigger LANGUAGE plpgsql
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

CREATE OR REPLACE FUNCTION emergency_access_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    erased_text CONSTANT text := 'motif effacé avec le compte';
    person_erased boolean;
    author_erased boolean;
BEGIN
    SELECT COALESCE(bool_or(u.id = OLD.user_id), false),
           COALESCE(bool_or(u.id = OLD.reviewed_by), false)
      INTO person_erased, author_erased
      FROM public.app_user u
     WHERE u.id IN (OLD.user_id, OLD.reviewed_by) AND u.erased_at IS NOT NULL;
    IF TG_OP = 'DELETE' THEN
        IF OLD.reviewed_at IS NULL THEN
            RAISE EXCEPTION 'emergency_access % : not reviewed yet', OLD.id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.notices < OLD.notices
       OR (OLD.ended_at IS NOT NULL
           AND (NEW.ended_at, NEW.ended_by) IS DISTINCT FROM (OLD.ended_at, OLD.ended_by))
       OR (OLD.reviewed_at IS NOT NULL
           AND (NEW.reviewed_by, NEW.reviewed_at, NEW.verdict, NEW.ended_at)
               IS DISTINCT FROM (OLD.reviewed_by, OLD.reviewed_at, OLD.verdict, OLD.ended_at))
       OR (OLD.review_note IS NOT NULL AND NEW.review_note IS DISTINCT FROM OLD.review_note
           AND NOT (NEW.review_note IS NOT DISTINCT FROM erased_text
                    AND (person_erased OR author_erased)))
       OR (NEW.reason <> OLD.reason AND NOT (NEW.reason = erased_text AND person_erased))
       OR (NEW.ticket IS DISTINCT FROM OLD.ticket
           AND NOT (NEW.ticket IS NULL AND person_erased)) THEN
        RAISE EXCEPTION 'emergency_access % : what is written stays', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.reviewed_at IS NULL AND NEW.reviewed_at IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public.app_user u
                         JOIN public.user_role r ON r.user_id = u.id AND r.role = 'policy'
                        WHERE u.id = NEW.reviewed_by AND u.state = 'active') THEN
        RAISE EXCEPTION 'emergency_access % : reviewed by a holder of the role policy', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

DROP VIEW admin_permission, user_administration;

ALTER TABLE user_role
    DROP CONSTRAINT user_role_scope,
    DROP COLUMN permissions,
    DROP COLUMN valid_until,
    DROP COLUMN user_group_id,
    DROP COLUMN account_group_id;
