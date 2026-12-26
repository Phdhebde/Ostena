-- Administration of the rights in the portal (ADR-0052, section 5).

-- Someone agrees each time: the decision point reads the rule as a window
-- that is never open (POL-E007), and an approval gives the access. The
-- request chooses the time, so the rule has no window of its own.
ALTER TABLE access_rule
    ADD COLUMN on_request boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT access_rule_on_request_of_allow
        CHECK (NOT on_request OR (effect = 'allow' AND schedule_id IS NULL
                                  AND request_id IS NULL AND emergency_id IS NULL));

-- An allowing rule ends within 366 days, or has the reserved end of what
-- has none: 9999-12-31T23:59:59Z. What an approval or an emergency gives
-- always ends.
ALTER TABLE access_rule
    DROP CONSTRAINT access_rule_check6,
    ADD CONSTRAINT access_rule_allow_ends
        CHECK (effect <> 'allow'
               OR (valid_until IS NOT NULL
                   AND (valid_until <= valid_from + 31622400
                        OR (valid_until = 253402300799
                            AND request_id IS NULL AND emergency_id IS NULL))));

-- A campaign whose only reviewer also decides on their own rights, opened
-- by an administrator who was told so (RVW-E005).
ALTER TABLE review_campaign ADD COLUMN self_review boolean NOT NULL DEFAULT false;

-- Nobody else decides on their own right: the campaign tells, so the rule
-- moves from a constraint of the line to its trigger.
ALTER TABLE review_item DROP CONSTRAINT review_item_check3;

-- As in migration 39, and the rule above.
CREATE OR REPLACE FUNCTION review_item_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    current text;
    self    boolean;
BEGIN
    SELECT c.state, c.self_review INTO current, self
      FROM public.review_campaign c WHERE c.id = OLD.campaign_id;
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
    IF NEW.decided_by = NEW.user_id AND self IS NOT TRUE THEN
        RAISE EXCEPTION 'review_item : nobody decides on their own right'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;
