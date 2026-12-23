-- The history goes: a later return to migration 35 starts a new one, known
-- since then.
DROP TRIGGER access_rule_revocation ON access_rule;
DROP TRIGGER access_right_revocation ON access_right;
DROP TRIGGER access_rule_revoked ON access_rule;
DROP TRIGGER access_right_revoked ON access_right;
DROP TRIGGER app_user_created ON app_user;
DROP TRIGGER resource_disabling ON resource;
DROP TRIGGER target_account_disabling ON target_account;
DROP TRIGGER app_user_disabling ON app_user;
DROP TRIGGER access_rule_stamp ON access_rule;
DROP TRIGGER access_right_stamp ON access_right;
DROP TRIGGER target_account_stamp ON target_account;
DROP TRIGGER resource_stamp ON resource;
DROP TRIGGER app_user_stamp ON app_user;
DROP TRIGGER approval_requirement_stamp ON approval_requirement;
DROP TRIGGER user_role_stamp ON user_role;
DROP TRIGGER account_group_member_stamp ON account_group_member;
DROP TRIGGER user_group_member_stamp ON user_group_member;
DROP TRIGGER app_user_history_erasure ON app_user;
DROP TRIGGER resource_zone_history ON resource;
DROP TRIGGER resource_history ON resource;
DROP TRIGGER target_account_history ON target_account;
DROP TRIGGER app_user_history ON app_user;
DROP TRIGGER approval_requirement_history ON approval_requirement;
DROP TRIGGER user_role_history ON user_role;
DROP TRIGGER account_group_member_history ON account_group_member;
DROP TRIGGER user_group_member_history ON user_group_member;

-- As migration 31 left it.
CREATE OR REPLACE FUNCTION access_rule_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.app_user u
                WHERE u.id = OLD.user_id AND u.erased_at IS NOT NULL) THEN
        RETURN OLD;
    END IF;
    IF OLD.request_id IS NULL
       OR OLD.valid_until IS NULL
       OR OLD.valid_until > extract(epoch FROM now()) THEN
        RAISE EXCEPTION 'access_rule % : only the past rule of an approval is deleted', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END;
$$;

DROP TABLE access_history_start;
DROP TABLE access_history;
DROP FUNCTION access_history_revocation();
DROP FUNCTION access_history_fixed();
DROP FUNCTION access_history_disabling();
DROP FUNCTION access_history_stamp();
DROP FUNCTION access_history_purge();
DROP FUNCTION access_history_raise();
DROP FUNCTION access_history_erasure();
DROP FUNCTION access_history_record();

REVOKE UPDATE (revoked_at, revoked_by) ON access_right FROM ostena_app;
GRANT UPDATE ON access_right TO ostena_app;
