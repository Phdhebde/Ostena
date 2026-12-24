-- Review of the rights (ADR-0040, section 10): the campaigns that confirm
-- or withdraw who has access, and the rights nobody uses any more.
--
-- A right reviewed is one person under one allowing rule (or one right of
-- ADR-0014). It is withdrawn by a suspension, which takes the rule from
-- this person only: the rule keeps applying to the others, no membership
-- changes, and deleting the row gives the right back. What an approval
-- granted (12 hours at most) is never reviewed.

-- In every table below, `source` is the rule or the right: exactly one of
-- `rule_id` and `right_id`.

CREATE TABLE review_campaign (
    id               uuid     PRIMARY KEY,
    -- The periodic campaign of the configuration that opened it.
    schedule         text     CHECK (schedule ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    -- The scope; neither: everything.
    account_group_id uuid     REFERENCES account_group (id),
    user_group_id    uuid     REFERENCES user_group (id),
    -- The instant whose accesses are reviewed, Unix seconds.
    opened_at        bigint   NOT NULL CHECK (opened_at > 0),
    opened_by        text     NOT NULL CHECK (char_length(opened_by) BETWEEN 1 AND 128),
    deadline_at      bigint   NOT NULL,
    -- `opening`: inside the transaction that writes the list, only.
    -- `expiring`: past the deadline, the unanswered rights being withdrawn.
    state            text     NOT NULL DEFAULT 'opening'
                              CHECK (state IN ('opening', 'open', 'expiring', 'closed',
                                               'cancelled')),
    -- Only the named reviewers decide; otherwise, every holder of the role
    -- `policy`.
    named_reviewers  boolean  NOT NULL,
    -- The deadline was put off once, for want of answers.
    postponed        boolean  NOT NULL DEFAULT false,
    -- The last announcement made of the deadline.
    notice           smallint NOT NULL DEFAULT 0 CHECK (notice BETWEEN 0 AND 3),
    closed_at        bigint,
    CHECK (account_group_id IS NULL OR user_group_id IS NULL),
    CHECK (deadline_at > opened_at),
    CHECK ((closed_at IS NOT NULL) = (state IN ('closed', 'cancelled')))
);

-- One campaign at a time on a scope.
CREATE UNIQUE INDEX review_campaign_scope ON review_campaign
    ((COALESCE(account_group_id, user_group_id, '00000000-0000-0000-0000-000000000000'::uuid)))
    WHERE closed_at IS NULL;
CREATE INDEX review_campaign_closed ON review_campaign (closed_at) WHERE closed_at IS NOT NULL;

CREATE TABLE review_reviewer (
    campaign_id uuid NOT NULL REFERENCES review_campaign (id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES app_user (id),
    PRIMARY KEY (campaign_id, user_id)
);

CREATE INDEX review_reviewer_user ON review_reviewer (user_id);

-- The rights to confirm: who had access at `opened_at`. The list is written
-- with the campaign and never changes; a decision is written once.
CREATE TABLE review_item (
    campaign_id uuid   NOT NULL REFERENCES review_campaign (id) ON DELETE CASCADE,
    user_id     uuid   NOT NULL REFERENCES app_user (id),
    right_id    uuid   REFERENCES access_right (id) ON DELETE CASCADE,
    rule_id     uuid   REFERENCES access_rule (id) ON DELETE CASCADE,
    source      uuid   NOT NULL GENERATED ALWAYS AS (COALESCE(rule_id, right_id)) STORED,
    -- By a reviewer: confirmed, withdrawn. At the deadline: expired (then
    -- suspended), gone (the person no longer had it), covered (confirmed
    -- meanwhile in another campaign), spared (the last administrator).
    decision    text   CHECK (decision IN ('confirmed', 'withdrawn', 'expired', 'gone',
                                           'covered', 'spared')),
    decided_by  uuid   REFERENCES app_user (id),
    decided_at  bigint,
    PRIMARY KEY (campaign_id, user_id, source),
    CHECK ((right_id IS NULL) <> (rule_id IS NULL)),
    CHECK ((decision IS NULL) = (decided_at IS NULL)),
    CHECK (COALESCE(decision IN ('confirmed', 'withdrawn'), false) = (decided_by IS NOT NULL)),
    -- Nobody decides on their own right.
    CHECK (decided_by <> user_id)
);

CREATE INDEX review_item_undecided ON review_item (campaign_id, user_id, source)
    WHERE decision IS NULL;
CREATE INDEX review_item_user ON review_item (user_id);
CREATE INDEX review_item_decider ON review_item (decided_by) WHERE decided_by IS NOT NULL;
CREATE INDEX review_item_right ON review_item (right_id) WHERE right_id IS NOT NULL;
CREATE INDEX review_item_rule ON review_item (rule_id) WHERE rule_id IS NOT NULL;

-- A rule taken from one person: read by the decision point.
CREATE TABLE right_suspension (
    user_id      uuid        NOT NULL REFERENCES app_user (id),
    right_id     uuid        REFERENCES access_right (id) ON DELETE CASCADE,
    rule_id      uuid        REFERENCES access_rule (id) ON DELETE CASCADE,
    source       uuid        NOT NULL GENERATED ALWAYS AS (COALESCE(rule_id, right_id)) STORED,
    -- review: withdrawn by a reviewer; expiry: not confirmed at the
    -- deadline; dormant: not used for long.
    origin       text        NOT NULL CHECK (origin IN ('review', 'expiry', 'dormant')),
    campaign_id  uuid        REFERENCES review_campaign (id) ON DELETE SET NULL,
    -- Clock of the core, Unix seconds.
    suspended_at bigint      NOT NULL CHECK (suspended_at > 0),
    -- For the history (migration 35).
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, source),
    CHECK ((right_id IS NULL) <> (rule_id IS NULL))
);

CREATE INDEX right_suspension_right ON right_suspension (right_id) WHERE right_id IS NOT NULL;
CREATE INDEX right_suspension_rule ON right_suspension (rule_id) WHERE rule_id IS NOT NULL;
CREATE INDEX right_suspension_campaign ON right_suspension (campaign_id)
    WHERE campaign_id IS NOT NULL;

-- The last use of a right, kept longer than the sessions: a day, no more
-- (days since 1970-01-01, UTC). `kept_day`: the last day someone confirmed
-- or restored it.
CREATE TABLE right_activity (
    user_id       uuid    NOT NULL REFERENCES app_user (id),
    right_id      uuid    REFERENCES access_right (id) ON DELETE CASCADE,
    rule_id       uuid    REFERENCES access_rule (id) ON DELETE CASCADE,
    source        uuid    NOT NULL GENERATED ALWAYS AS (COALESCE(rule_id, right_id)) STORED,
    last_used_day integer CHECK (last_used_day > 0),
    kept_day      integer CHECK (kept_day > 0),
    PRIMARY KEY (user_id, source),
    CHECK ((right_id IS NULL) <> (rule_id IS NULL))
);

CREATE INDEX right_activity_right ON right_activity (right_id) WHERE right_id IS NOT NULL;
CREATE INDEX right_activity_rule ON right_activity (rule_id) WHERE rule_id IS NOT NULL;

-- Since which day the uses are known: a right is never called unused for a
-- time before it.
CREATE TABLE right_activity_start (
    id        boolean PRIMARY KEY DEFAULT true CHECK (id),
    known_day integer NOT NULL CHECK (known_day > 0)
);

-- A right found unused, since when.
CREATE TABLE dormant_right (
    user_id    uuid   NOT NULL REFERENCES app_user (id),
    right_id   uuid   REFERENCES access_right (id) ON DELETE CASCADE,
    rule_id    uuid   REFERENCES access_rule (id) ON DELETE CASCADE,
    source     uuid   NOT NULL GENERATED ALWAYS AS (COALESCE(rule_id, right_id)) STORED,
    flagged_at bigint NOT NULL CHECK (flagged_at > 0),
    PRIMARY KEY (user_id, source),
    CHECK ((right_id IS NULL) <> (rule_id IS NULL))
);

CREATE INDEX dormant_right_right ON dormant_right (right_id) WHERE right_id IS NOT NULL;
CREATE INDEX dormant_right_rule ON dormant_right (rule_id) WHERE rule_id IS NOT NULL;

-- The periodic campaigns of the configuration: up to when their dates were
-- handled, Unix seconds.
CREATE TABLE review_schedule (
    name       text   PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    handled_at bigint NOT NULL CHECK (handled_at > 0)
);

-- Who holds which allowing rule or right, neither revoked nor born of an
-- approval, whatever its dates. `held_since`: since when, Unix seconds.
CREATE VIEW held_right AS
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
   AND r.request_id IS NULL
UNION ALL
SELECT m.user_id, r.id, NULL, r.id, r.valid_from, r.valid_until,
       GREATEST(r.valid_from, ceil(extract(epoch FROM GREATEST(r.created_at, m.added_at)))::bigint)
  FROM access_rule r JOIN user_group_member m ON m.group_id = r.user_group_id
 WHERE r.effect = 'allow' AND r.revoked_at IS NULL AND r.request_id IS NULL;

-- A campaign goes forward only: its scope and its instant never change, its
-- deadline is only put off, a closed one is final and the only kind deleted.
CREATE FUNCTION review_campaign_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.closed_at IS NULL THEN
            RAISE EXCEPTION 'review_campaign % : only a closed campaign is deleted', OLD.id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.deadline_at < OLD.deadline_at
       OR NOT (OLD.state = NEW.state AND OLD.closed_at IS NULL
               OR (OLD.state, NEW.state) IN (('opening', 'open'), ('open', 'expiring'),
                                             ('open', 'cancelled'), ('expiring', 'closed'))) THEN
        RAISE EXCEPTION 'review_campaign % : a campaign only goes forward', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER review_campaign_guard BEFORE UPDATE OR DELETE ON review_campaign
    FOR EACH ROW EXECUTE FUNCTION review_campaign_guard();

-- The list is written while the campaign opens.
CREATE FUNCTION review_list_frozen() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM (SELECT DISTINCT campaign_id FROM added) a
                 JOIN public.review_campaign c ON c.id = a.campaign_id
                WHERE c.state <> 'opening') THEN
        RAISE EXCEPTION '% : the list of a campaign is written at its opening', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER review_item_frozen AFTER INSERT ON review_item
    REFERENCING NEW TABLE AS added
    FOR EACH STATEMENT EXECUTE FUNCTION review_list_frozen();
CREATE TRIGGER review_reviewer_frozen AFTER INSERT ON review_reviewer
    REFERENCING NEW TABLE AS added
    FOR EACH STATEMENT EXECUTE FUNCTION review_list_frozen();

-- A decision is final. A reviewer decides on an open campaign, the core on
-- one past its deadline. A line only goes with its campaign, or with the
-- person it is about.
CREATE FUNCTION review_item_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    current text;
BEGIN
    SELECT c.state INTO current FROM public.review_campaign c WHERE c.id = OLD.campaign_id;
    IF TG_OP = 'DELETE' THEN
        IF current IN ('opening', 'open', 'expiring')
           AND NOT EXISTS (SELECT 1 FROM public.app_user u
                            WHERE u.id = OLD.user_id AND u.erased_at IS NOT NULL) THEN
            RAISE EXCEPTION 'review_item : a line of a current campaign is not deleted'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.decision IS NOT NULL
       OR current IS DISTINCT FROM
          (CASE WHEN NEW.decided_by IS NULL THEN 'expiring' ELSE 'open' END) THEN
        RAISE EXCEPTION 'review_item : decided once, before the deadline by a reviewer'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER review_item_guard BEFORE UPDATE OR DELETE ON review_item
    FOR EACH ROW EXECUTE FUNCTION review_item_guard();

-- The last use, written from the sessions themselves: the service can read
-- it and forget it, not make it up.
CREATE FUNCTION right_activity_used() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO public.right_activity AS a (user_id, right_id, rule_id, last_used_day)
    SELECT l.user_id, g.right_id, g.rule_id, (NEW.opened_at / 86400)::integer
      FROM public.access_grant g
      JOIN public.login_session l ON l.id = g.login_session_id
      LEFT JOIN public.access_rule r ON r.id = g.rule_id
     WHERE g.jti = NEW.jti AND r.request_id IS NULL
    ON CONFLICT (user_id, source) DO UPDATE SET last_used_day = EXCLUDED.last_used_day
     WHERE a.last_used_day IS NULL OR a.last_used_day < EXCLUDED.last_used_day;
    RETURN NULL;
END;
$$;

INSERT INTO right_activity (user_id, right_id, rule_id, last_used_day)
SELECT l.user_id, g.right_id, g.rule_id, max(s.opened_at / 86400)::integer
  FROM access_session s
  JOIN access_grant g ON g.jti = s.jti
  JOIN login_session l ON l.id = g.login_session_id
  JOIN app_user u ON u.id = l.user_id AND u.erased_at IS NULL
  LEFT JOIN access_right d ON d.id = g.right_id
  LEFT JOIN access_rule r ON r.id = g.rule_id
 WHERE r.request_id IS NULL AND d.revoked_at IS NULL AND r.revoked_at IS NULL
   AND s.opened_at >= 86400
 GROUP BY l.user_id, g.right_id, g.rule_id;

-- As far back as the sessions still kept, those of a hold aside.
INSERT INTO right_activity_start (known_day)
SELECT COALESCE(min(s.opened_at), extract(epoch FROM now())::bigint)::bigint / 86400
  FROM access_session s
 WHERE s.opened_at >= 86400
   AND NOT EXISTS (SELECT 1 FROM retention_hold h WHERE h.session_id = s.id);

CREATE TRIGGER access_session_activity AFTER INSERT ON access_session
    FOR EACH ROW EXECUTE FUNCTION right_activity_used();

-- The decision point reads the suspensions; the history tells them once
-- ended (migration 35).
CREATE TRIGGER right_suspension_policy AFTER INSERT OR DELETE ON right_suspension
    FOR EACH STATEMENT EXECUTE FUNCTION policy_changed();
CREATE TRIGGER right_suspension_stamp BEFORE INSERT ON right_suspension
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('created_at');

-- right_suspended       subject: user, object: rule or right, value: origin
ALTER TABLE access_history
    DROP CONSTRAINT access_history_kind_check,
    ADD CONSTRAINT access_history_kind_check
        CHECK (kind IN ('user_group_member', 'account_group_member', 'user_role',
                        'user_disabled', 'resource_disabled', 'account_disabled',
                        'resource_time_zone', 'approval_requirement', 'right_suspended'));

CREATE FUNCTION right_suspension_ended() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- What concerns an erased account leaves no trace.
    INSERT INTO public.access_history (kind, subject, object, value, started_at, ended_at)
    SELECT 'right_suspended', u.id, OLD.source, OLD.origin, LEAST(OLD.created_at, now()), now()
      FROM public.app_user u WHERE u.id = OLD.user_id AND u.erased_at IS NULL;
    RETURN NULL;
END;
$$;

CREATE TRIGGER right_suspension_history AFTER DELETE ON right_suspension
    FOR EACH ROW EXECUTE FUNCTION right_suspension_ended();

-- Migration 35, and the suspensions.
CREATE OR REPLACE FUNCTION access_history_erasure() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM public.access_history
     WHERE kind IN ('user_group_member', 'user_role', 'user_disabled', 'right_suspended')
       AND subject = NEW.id;
    UPDATE public.access_history_start SET last_erasure = GREATEST(last_erasure, now());
    RETURN NULL;
END;
$$;

-- The service (ADR-0011, roles): it cannot change a list, a decision, nor
-- the date of a use.
GRANT SELECT, INSERT, DELETE ON review_campaign TO ostena_app;
GRANT UPDATE (state, deadline_at, postponed, notice, closed_at) ON review_campaign TO ostena_app;
GRANT SELECT, INSERT, DELETE ON review_reviewer TO ostena_app;
GRANT SELECT, INSERT, DELETE ON review_item TO ostena_app;
GRANT UPDATE (decision, decided_by, decided_at) ON review_item TO ostena_app;
GRANT SELECT, INSERT, DELETE ON right_suspension TO ostena_app;
GRANT SELECT, DELETE ON right_activity TO ostena_app;
GRANT INSERT (user_id, right_id, rule_id, kept_day), UPDATE (kept_day) ON right_activity TO ostena_app;
GRANT SELECT ON right_activity_start, held_right TO ostena_app;
GRANT SELECT, INSERT, DELETE ON dormant_right TO ostena_app;
GRANT SELECT, INSERT ON review_schedule TO ostena_app;
GRANT UPDATE (handled_at) ON review_schedule TO ostena_app;
