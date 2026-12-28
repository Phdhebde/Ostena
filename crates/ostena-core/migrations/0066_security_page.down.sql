-- As migration 65 wrote it.
CREATE OR REPLACE FUNCTION listed_rights(now_secs bigint, soon_secs bigint, patterns text[], kept text,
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

DROP FUNCTION privileged_account(text);
