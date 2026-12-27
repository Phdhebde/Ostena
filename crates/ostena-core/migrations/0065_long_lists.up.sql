-- The long lists of the administration (ADR-0058): the server searches,
-- filters and cuts, the browser only holds a page.

-- A text without case nor the usual accents, as `plain` of
-- `ostena_common::api::listing` writes what is searched. The accented
-- capitals are there for the databases whose collation is `C`.
CREATE FUNCTION plain_text(text) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    AS $$ SELECT translate(lower($1),
                           'àáâãäåçèéêëìíîïñòóôõöùúûüýÿÀÁÂÃÄÅÇÈÉÊËÌÍÎÏÑÒÓÔÕÖÙÚÛÜÝŸ',
                           'aaaaaaceeeeiiiinooooouuuuyyaaaaaaceeeeiiiinooooouuuuyy') $$;

-- Every right neither revoked nor born of an approval or of an emergency:
-- the rules (ADR-0022) and the rights of ADR-0014, with their names.
CREATE VIEW listed_right AS
    WITH held AS (
        SELECT r.id, r.user_id, r.user_group_id, r.account_id, r.account_group_id, r.protocols,
               r.effect, r.functions, r.schedule_id, r.on_request, r.valid_until,
               r.max_session_secs
          FROM access_rule r
         WHERE r.revoked_at IS NULL AND r.request_id IS NULL AND r.emergency_id IS NULL
        UNION ALL
        SELECT d.id, d.user_id, NULL, d.account_id, NULL, ARRAY[d.protocol], 'allow',
               d.functions, NULL, false, d.valid_until, d.max_session_secs
          FROM access_right d
         WHERE d.revoked_at IS NULL)
    SELECT h.id, h.user_id, h.user_group_id, h.account_id, h.account_group_id, h.protocols,
           h.effect, h.functions, s.name AS schedule, h.on_request, h.valid_until,
           h.max_session_secs,
           COALESCE(u.name, ug.name) AS subject,
           COALESCE(u.display_name, ug.display_name, ug.name) AS subject_name,
           COALESCE(t.name, ag.name) AS target,
           t.display_name AS target_name,
           a.name AS account,
           g.id AS gateway_id,
           g.name AS gateway
      FROM held h
      LEFT JOIN app_user u ON u.id = h.user_id
      LEFT JOIN user_group ug ON ug.id = h.user_group_id
      LEFT JOIN target_account a ON a.id = h.account_id
      LEFT JOIN resource t ON t.id = a.resource_id
      LEFT JOIN gateway_group g ON g.id = t.gateway_group
      LEFT JOIN account_group ag ON ag.id = h.account_group_id
      LEFT JOIN access_schedule s ON s.id = h.schedule_id
     WHERE u.erased_at IS NULL;
GRANT SELECT ON listed_right TO ostena_app;

-- Those in force at `now_secs` or later that a page of the portal asks for:
-- the list and the map read the same ones. Every filter but the first is
-- NULL when it is not asked.
CREATE FUNCTION listed_rights(now_secs bigint, soon_secs bigint, patterns text[], kept text,
                            only_ids uuid[], from_ids uuid[], to_ids uuid[],
                            within_id uuid)
    RETURNS SETOF listed_right
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$
        SELECT h.* FROM listed_right h
         WHERE (h.valid_until IS NULL OR h.valid_until > now_secs)
           AND (only_ids IS NULL OR h.id = ANY (only_ids))
           AND (from_ids IS NULL OR h.user_id = ANY (from_ids)
                OR h.user_group_id = ANY (from_ids))
           AND (to_ids IS NULL OR h.account_id = ANY (to_ids)
                OR h.account_group_id = ANY (to_ids) OR h.gateway_id = ANY (to_ids))
           AND (within_id IS NULL OR h.account_group_id = within_id
                OR EXISTS (SELECT 1 FROM account_group_member w
                            WHERE w.group_id = within_id AND w.account_id = h.account_id))
           AND CASE kept
               WHEN 'soon' THEN h.effect = 'allow' AND h.valid_until <= soon_secs
               WHEN 'single' THEN h.user_id IS NOT NULL
               WHEN 'unused' THEN h.effect = 'allow' AND NOT EXISTS (
                        SELECT 1 FROM right_activity v
                         WHERE (v.rule_id = h.id OR v.right_id = h.id)
                           AND v.last_used_day IS NOT NULL)
               ELSE true END
           AND plain_text(concat_ws(' ', h.subject, h.subject_name, h.target, h.target_name,
                                    h.account, h.gateway)) LIKE ALL (patterns) $$;
