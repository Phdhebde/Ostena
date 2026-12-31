DROP TRIGGER access_session_forget_client_addr ON access_session;
DROP FUNCTION forget_client_addr();
ALTER TABLE access_grant DROP COLUMN client_addr;

-- The view and its function, as migrations 65 and 66 wrote them.
DROP FUNCTION listed_rights(bigint, bigint, text[], text, uuid[], uuid[], uuid[], uuid);
DROP VIEW listed_right;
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
               -- The groups that hold one are found once, not for each right.
               WHEN 'powerful' THEN h.effect = 'allow' AND NOT h.on_request
                    AND (privileged_account(h.account) OR h.account_group_id IN (
                        SELECT w.group_id FROM account_group_member w
                          JOIN target_account p ON p.id = w.account_id
                         WHERE privileged_account(p.name)))
               ELSE true END
           AND plain_text(concat_ws(' ', h.subject, h.subject_name, h.target, h.target_name,
                                    h.account, h.gateway)) LIKE ALL (patterns) $$;

-- Without its network, a rule would open from anywhere: revoked first, by the
-- migration account. Only when there are some, as in migration 17.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_rule WHERE network_id IS NOT NULL AND revoked_at IS NULL) THEN
        UPDATE access_rule SET revoked_at = now(), revoked_by = 'migration 0068 (retour)'
            WHERE network_id IS NOT NULL AND revoked_at IS NULL;
    END IF;
END;
$$;
ALTER TABLE access_rule DROP CONSTRAINT access_rule_network_of_allow, DROP COLUMN network_id;
DROP TABLE source_network;
