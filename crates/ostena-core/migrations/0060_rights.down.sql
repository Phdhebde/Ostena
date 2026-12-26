-- Back to the previous migration (ADR-0011, reversible migrations): a rule
-- on request would open at any time in schema 59, wider than written. It is
-- revoked first. A rule without end gets the longest end that schema 59
-- knows, 366 days after its start. No statement for nothing: it would raise
-- the version of the policy.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_rule WHERE on_request AND revoked_at IS NULL) THEN
        UPDATE access_rule SET revoked_at = now(), revoked_by = 'migration:60'
         WHERE on_request AND revoked_at IS NULL;
    END IF;
    IF EXISTS (SELECT 1 FROM access_rule WHERE effect = 'allow'
                                           AND valid_until > valid_from + 31622400) THEN
        -- The revoked ones too: the constraint holds for them.
        UPDATE access_rule SET valid_until = valid_from + 31622400
         WHERE effect = 'allow' AND valid_until > valid_from + 31622400;
    END IF;
END $$;

ALTER TABLE access_rule
    DROP CONSTRAINT access_rule_allow_ends,
    ADD CONSTRAINT access_rule_check6
        CHECK (effect <> 'allow'
               OR (valid_until IS NOT NULL AND valid_until <= valid_from + 31622400)),
    DROP CONSTRAINT access_rule_on_request_of_allow,
    DROP COLUMN on_request;

-- As in migration 39.
CREATE OR REPLACE FUNCTION review_item_guard() RETURNS trigger LANGUAGE plpgsql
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

-- What someone decided on their own right stays as the past it is: the
-- constraint holds for the lines to come.
ALTER TABLE review_item
    ADD CONSTRAINT review_item_check3 CHECK (decided_by <> user_id) NOT VALID;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM review_item WHERE decided_by = user_id) THEN
        ALTER TABLE review_item VALIDATE CONSTRAINT review_item_check3;
    END IF;
END $$;
ALTER TABLE review_campaign DROP COLUMN self_review;
