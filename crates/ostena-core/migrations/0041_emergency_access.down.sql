-- Back to the previous migration (ADR-0011, reversible migrations). The
-- former core has no review of the emergency accesses: refused while one
-- still waits for its own.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM emergency_access WHERE reviewed_at IS NULL) THEN
        RAISE EXCEPTION 'des accès d''urgence attendent leur revue : portail, « Accès d''urgence »';
    END IF;
END $$;

-- Reviewed, hence ended: nothing lives on as an ordinary rule. No statement
-- for nothing: it would raise the version of the policy.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_rule WHERE emergency_id IS NOT NULL
                                           AND revoked_at IS NULL) THEN
        UPDATE access_rule SET revoked_at = now(), revoked_by = 'migration:41'
         WHERE emergency_id IS NOT NULL AND revoked_at IS NULL;
    END IF;
END $$;

-- As in migrations 35, 34 and 39.
CREATE OR REPLACE FUNCTION access_rule_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.app_user u
                WHERE u.id = OLD.user_id AND u.erased_at IS NOT NULL) THEN
        RETURN OLD;
    END IF;
    IF OLD.request_id IS NULL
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
   AND r.request_id IS NULL
UNION ALL
SELECT m.user_id, r.id, NULL, r.id, r.valid_from, r.valid_until,
       GREATEST(r.valid_from, ceil(extract(epoch FROM GREATEST(r.created_at, m.added_at)))::bigint)
  FROM access_rule r JOIN user_group_member m ON m.group_id = r.user_group_id
 WHERE r.effect = 'allow' AND r.revoked_at IS NULL AND r.request_id IS NULL;

CREATE OR REPLACE FUNCTION right_activity_used() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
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

DROP TRIGGER access_rule_of_emergency ON access_rule;
DROP FUNCTION access_rule_of_emergency();
ALTER TABLE access_rule DROP COLUMN emergency_id;
DROP TABLE emergency_access;
DROP FUNCTION emergency_access_guard();
DROP FUNCTION emergency_access_opening();
DROP FUNCTION emergency_covers(uuid, uuid, uuid, text, bigint);
ALTER TABLE access_rule DROP COLUMN emergency_secs;
