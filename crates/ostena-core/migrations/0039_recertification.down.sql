-- The review of the rights goes. A binary of migration 38 does not read the
-- suspensions: each one still in force becomes a refusal of the same access
-- for the same person, until the end of the right. Stricter than the
-- suspension (it also wins over another rule), never wider.
-- No statement for nothing: it would raise the version of the policy.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM right_suspension) THEN
        INSERT INTO access_rule (id, user_id, account_id, account_group_id, protocols, effect,
                                 valid_from, valid_until, created_by)
        SELECT gen_random_uuid(), s.user_id, COALESCE(d.account_id, r.account_id), r.account_group_id,
               COALESCE(r.protocols, ARRAY[d.protocol]), 'deny', s.suspended_at,
               COALESCE(d.valid_until, r.valid_until), 'migration:39'
          FROM right_suspension s
          LEFT JOIN access_right d ON d.id = s.right_id
          LEFT JOIN access_rule r ON r.id = s.rule_id
         WHERE COALESCE(d.revoked_at, r.revoked_at) IS NULL
           AND COALESCE(d.valid_until, r.valid_until) > GREATEST(s.suspended_at,
                                                                 extract(epoch FROM now())::bigint);
    END IF;
END;
$$;

DROP TRIGGER access_session_activity ON access_session;

DROP VIEW held_right;
DROP TABLE review_schedule;
DROP TABLE dormant_right;
DROP TABLE right_activity_start;
DROP TABLE right_activity;
DROP TABLE right_suspension;
DROP TABLE review_item;
DROP TABLE review_reviewer;
DROP TABLE review_campaign;
DROP FUNCTION right_suspension_ended();
DROP FUNCTION right_activity_used();
DROP FUNCTION review_item_guard();
DROP FUNCTION review_list_frozen();
DROP FUNCTION review_campaign_guard();

-- As migration 35 left them.
DELETE FROM access_history WHERE kind = 'right_suspended';
ALTER TABLE access_history
    DROP CONSTRAINT access_history_kind_check,
    ADD CONSTRAINT access_history_kind_check
        CHECK (kind IN ('user_group_member', 'account_group_member', 'user_role',
                        'user_disabled', 'resource_disabled', 'account_disabled',
                        'resource_time_zone', 'approval_requirement'));

CREATE OR REPLACE FUNCTION access_history_erasure() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM public.access_history
     WHERE kind IN ('user_group_member', 'user_role', 'user_disabled') AND subject = NEW.id;
    UPDATE public.access_history_start SET last_erasure = GREATEST(last_erasure, now());
    RETURN NULL;
END;
$$;
