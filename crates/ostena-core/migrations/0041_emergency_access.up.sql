-- Emergency access (ADR-0039, section 11): a rule may let the person it
-- covers in at once, without approver nor window, for a short time and for
-- a reason, reviewed afterwards by someone else.
--
-- An opening creates a rule on the person and the account, as an approval
-- does (migration 19), named by `access_rule.emergency_id`. The decision
-- point reads it only while the rule it comes from still covers the person
-- and the account.

ALTER TABLE access_rule
    -- How long an emergency access under this rule lasts at most; none: the
    -- rule allows no emergency access. Set at the creation only.
    ADD COLUMN emergency_secs integer CHECK (emergency_secs BETWEEN 300 AND 14400),
    ADD CONSTRAINT access_rule_emergency_of_allow
        CHECK (emergency_secs IS NULL OR (effect = 'allow' AND request_id IS NULL));

CREATE TABLE emergency_access (
    id             uuid     PRIMARY KEY,
    user_id        uuid     NOT NULL REFERENCES app_user (id),
    account_id     uuid     NOT NULL REFERENCES target_account (id),
    protocol       text     NOT NULL CHECK (protocol IN ('ssh', 'rdp', 'vnc', 'web')),
    -- The rule that allows it.
    source_rule_id uuid     NOT NULL REFERENCES access_rule (id),
    reason         text     NOT NULL CHECK (char_length(btrim(reason)) BETWEEN 10 AND 500
                                            AND char_length(reason) <= 500),
    ticket         text     CHECK (ticket ~ '^[A-Za-z0-9._:/-]{1,64}$'),
    -- What the ticket system answered at the opening; `unchecked`: a ticket,
    -- and no ticket system configured. Kept when the ticket goes.
    ticket_check   text     NOT NULL
                            CHECK (ticket_check IN ('none', 'unchecked', 'valid', 'refused',
                                                    'unavailable')),
    -- Clock of the core, Unix seconds, as every instant below.
    opened_at      bigint   NOT NULL CHECK (opened_at > 0),
    valid_until    bigint   NOT NULL,
    -- Ended before its time, by the person or by a holder of `policy`.
    ended_at       bigint,
    ended_by       uuid     REFERENCES app_user (id),
    -- The review, never given up: reminded until it is made.
    review_due_at  bigint   NOT NULL,
    next_notice_at bigint   NOT NULL,
    notices        integer  NOT NULL DEFAULT 0 CHECK (notices >= 0),
    reviewed_by    uuid     REFERENCES app_user (id),
    reviewed_at    bigint,
    verdict        text     CHECK (verdict IN ('justified', 'not_justified')),
    review_note    text     CHECK (char_length(btrim(review_note)) BETWEEN 10 AND 500
                                   AND char_length(review_note) <= 500),
    CHECK (ticket IS NULL OR ticket_check <> 'none'),
    CHECK (valid_until > opened_at AND valid_until <= opened_at + 14400),
    CHECK ((ended_at IS NULL) = (ended_by IS NULL)),
    CHECK (ended_at >= opened_at AND ended_at < valid_until),
    CHECK (review_due_at > valid_until),
    CHECK ((reviewed_at IS NULL) = (reviewed_by IS NULL)
           AND (reviewed_at IS NULL) = (verdict IS NULL)
           AND (reviewed_at IS NULL) = (review_note IS NULL)),
    -- Never the person, and once the access has ended.
    CHECK (reviewed_by <> user_id),
    CHECK (reviewed_at >= LEAST(valid_until, ended_at))
);

CREATE INDEX emergency_access_user ON emergency_access (user_id, opened_at DESC);
CREATE INDEX emergency_access_opened ON emergency_access (opened_at DESC);
CREATE INDEX emergency_access_unreviewed ON emergency_access (next_notice_at)
    WHERE reviewed_at IS NULL;
CREATE INDEX emergency_access_source ON emergency_access (source_rule_id);
CREATE INDEX emergency_access_reviewer ON emergency_access (reviewed_by)
    WHERE reviewed_by IS NOT NULL;
CREATE INDEX emergency_access_ender ON emergency_access (ended_by) WHERE ended_by IS NOT NULL;

ALTER TABLE access_rule
    ADD COLUMN emergency_id uuid UNIQUE REFERENCES emergency_access (id),
    ADD CONSTRAINT access_rule_emergency_allows
        CHECK (emergency_id IS NULL
               OR (effect = 'allow' AND user_id IS NOT NULL AND account_id IS NOT NULL
                   AND request_id IS NULL AND emergency_secs IS NULL AND schedule_id IS NULL));

-- Whether `rule` lets `person` open an emergency access on `account` by
-- `protocol` at `instant`: its window does not matter, everything else does.
CREATE FUNCTION emergency_covers(rule uuid, person uuid, account uuid, protocol text,
                                 instant bigint)
    RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.access_rule r
         WHERE r.id = $1 AND r.effect = 'allow' AND r.emergency_secs IS NOT NULL
           AND r.revoked_at IS NULL AND r.valid_from <= $5 AND r.valid_until > $5
           AND $4 = ANY (r.protocols)
           AND (r.user_id = $2
                OR EXISTS (SELECT 1 FROM public.user_group_member m
                            WHERE m.group_id = r.user_group_id AND m.user_id = $2))
           AND (r.account_id = $3
                OR EXISTS (SELECT 1 FROM public.account_group_member m
                            WHERE m.group_id = r.account_group_id AND m.account_id = $3))
           AND NOT EXISTS (SELECT 1 FROM public.right_suspension s
                            WHERE s.source = r.id AND s.user_id = $2))
$$;

-- Whatever the core does: an opening stays within a rule that allows it.
CREATE FUNCTION emergency_access_opening() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.ended_at IS NOT NULL OR NEW.reviewed_at IS NOT NULL OR NEW.notices <> 0
       OR NOT public.emergency_covers(NEW.source_rule_id, NEW.user_id, NEW.account_id,
                                      NEW.protocol, NEW.opened_at)
       OR NOT EXISTS (SELECT 1 FROM public.access_rule r
                       WHERE r.id = NEW.source_rule_id AND NEW.valid_until <= r.valid_until
                         AND NEW.valid_until <= NEW.opened_at + r.emergency_secs) THEN
        RAISE EXCEPTION 'emergency_access % : beyond its rule', NEW.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER emergency_access_opening BEFORE INSERT ON emergency_access
    FOR EACH ROW EXECUTE FUNCTION emergency_access_opening();

-- Nor does the rule of an opening give more than the opening and the rule it
-- comes from.
CREATE FUNCTION access_rule_of_emergency() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.emergency_access e
          JOIN public.access_rule s ON s.id = e.source_rule_id
         WHERE e.id = NEW.emergency_id AND e.user_id = NEW.user_id
           AND e.account_id = NEW.account_id AND NEW.protocols = ARRAY[e.protocol]
           AND NEW.valid_from >= e.opened_at AND NEW.valid_until <= e.valid_until
           AND e.ended_at IS NULL AND e.reviewed_at IS NULL
           AND NEW.functions <@ s.functions AND NEW.max_session_secs <= s.max_session_secs
           AND (s.max_file_mib IS NULL OR NEW.max_file_mib <= s.max_file_mib)) THEN
        RAISE EXCEPTION 'access_rule % : beyond its emergency access', NEW.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_rule_of_emergency BEFORE INSERT ON access_rule
    FOR EACH ROW WHEN (NEW.emergency_id IS NOT NULL)
    EXECUTE FUNCTION access_rule_of_emergency();

-- An emergency access is ended once and reviewed once, by an active holder
-- of the role `policy`; it is never deleted before its review. Its texts
-- only go with an erased account.
CREATE FUNCTION emergency_access_guard() RETURNS trigger LANGUAGE plpgsql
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

CREATE TRIGGER emergency_access_guard BEFORE UPDATE OR DELETE ON emergency_access
    FOR EACH ROW EXECUTE FUNCTION emergency_access_guard();

-- Migration 35, and the past rule of an emergency access.
CREATE OR REPLACE FUNCTION access_rule_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.app_user u
                WHERE u.id = OLD.user_id AND u.erased_at IS NOT NULL) THEN
        RETURN OLD;
    END IF;
    IF (OLD.request_id IS NULL AND OLD.emergency_id IS NULL)
       OR OLD.valid_until IS NULL
       OR OLD.valid_until > extract(epoch FROM now())
       OR OLD.valid_until > (SELECT extract(epoch FROM s.known_since)
                               FROM public.access_history_start s) THEN
        RAISE EXCEPTION 'access_rule % : only the past rule of an approval is deleted', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END;
$$;

-- Migration 34; and an account is held as long as one of its emergency
-- accesses is not reviewed, or if it reviewed or ended the one a held
-- session was opened under.
CREATE OR REPLACE FUNCTION account_held(uuid) RETURNS boolean LANGUAGE sql STABLE
    SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.retention_hold h
          JOIN public.access_session s ON s.id = h.session_id
          JOIN public.access_grant g ON g.jti = s.jti
          JOIN public.login_session l ON l.id = g.login_session_id
          LEFT JOIN public.access_rule r ON r.id = g.rule_id
          LEFT JOIN public.access_request q ON q.id = r.request_id
          LEFT JOIN public.emergency_access e ON e.id = r.emergency_id
         WHERE l.user_id = $1 OR q.decided_by = $1 OR e.reviewed_by = $1 OR e.ended_by = $1
            OR EXISTS (SELECT 1 FROM public.access_request_approval a
                        WHERE a.request_id = q.id AND a.approver_id = $1))
        OR EXISTS (SELECT 1 FROM public.emergency_access e
                    WHERE e.user_id = $1 AND e.reviewed_at IS NULL)
$$;

-- Migration 39, without what an emergency access created: it lasts four
-- hours at most and has a review of its own.
CREATE OR REPLACE VIEW held_right AS
SELECT r.user_id, r.id AS source, r.id AS right_id, NULL::uuid AS rule_id,
       r.valid_from, r.valid_until,
       GREATEST(r.valid_from, ceil(extract(epoch FROM r.created_at))::bigint) AS held_since
  FROM access_right r
 WHERE r.revoked_at IS NULL
UNION ALL
SELECT r.user_id, r.id, NULL, r.id, r.valid_from, r.valid_until,
       GREATEST(r.valid_from, ceil(extract(epoch FROM r.created_at))::bigint)
  FROM access_rule r
 WHERE r.user_id IS NOT NULL AND r.effect = 'allow' AND r.revoked_at IS NULL
   AND r.request_id IS NULL AND r.emergency_id IS NULL
UNION ALL
SELECT m.user_id, r.id, NULL, r.id, r.valid_from, r.valid_until,
       GREATEST(r.valid_from, ceil(extract(epoch FROM GREATEST(r.created_at, m.added_at)))::bigint)
  FROM access_rule r JOIN user_group_member m ON m.group_id = r.user_group_id
 WHERE r.effect = 'allow' AND r.revoked_at IS NULL AND r.request_id IS NULL;

-- Migration 39; a session under an emergency access is a use of the rule
-- that allowed it.
CREATE OR REPLACE FUNCTION right_activity_used() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO public.right_activity AS a (user_id, right_id, rule_id, last_used_day)
    SELECT l.user_id, g.right_id, COALESCE(e.source_rule_id, g.rule_id),
           (NEW.opened_at / 86400)::integer
      FROM public.access_grant g
      JOIN public.login_session l ON l.id = g.login_session_id
      LEFT JOIN public.access_rule r ON r.id = g.rule_id
      LEFT JOIN public.emergency_access e ON e.id = r.emergency_id
     WHERE g.jti = NEW.jti AND r.request_id IS NULL
    ON CONFLICT (user_id, source) DO UPDATE SET last_used_day = EXCLUDED.last_used_day
     WHERE a.last_used_day IS NULL OR a.last_used_day < EXCLUDED.last_used_day;
    RETURN NULL;
END;
$$;

-- The service (ADR-0011, roles): it cannot change who, what nor when.
GRANT SELECT, INSERT, DELETE ON emergency_access TO ostena_app;
GRANT UPDATE (ended_at, ended_by, next_notice_at, notices, reviewed_by, reviewed_at, verdict,
              review_note, reason, ticket) ON emergency_access TO ostena_app;
