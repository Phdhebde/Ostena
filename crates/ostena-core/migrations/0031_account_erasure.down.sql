-- Back to the previous migration (ADR-0011, reversible migrations): the
-- service no longer erases the accounts. The accounts already erased stay
-- so: their rows, reduced to their UUID, are disabled local accounts.

REVOKE UPDATE (reason) ON access_request FROM ostena_app;
REVOKE DELETE ON app_user, user_credential, webauthn_credential, access_right FROM ostena_app;
DROP TRIGGER access_request_reason ON access_request;
DROP FUNCTION access_request_reason();
DROP TRIGGER access_right_deletion ON access_right;
DROP FUNCTION access_right_deletion();
DROP TRIGGER webauthn_credential_deletion ON webauthn_credential;
DROP TRIGGER user_credential_deletion ON user_credential;
DROP FUNCTION credential_deletion();
DROP TRIGGER app_user_deletion ON app_user;
DROP TRIGGER app_user_erasure ON app_user;
DROP FUNCTION app_user_erasure();
DROP FUNCTION account_held(uuid);

-- As in migration 30.
CREATE OR REPLACE FUNCTION access_rule_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF OLD.request_id IS NULL
       OR OLD.valid_until IS NULL
       OR OLD.valid_until > extract(epoch FROM now()) THEN
        RAISE EXCEPTION 'access_rule % : only the past rule of an approval is deleted', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END;
$$;

DROP INDEX access_request_decider;
DROP INDEX app_user_disabled;
ALTER TABLE app_user
    DROP CONSTRAINT app_user_erased_check,
    DROP CONSTRAINT app_user_source_gone_check,
    DROP COLUMN source_gone_at,
    DROP COLUMN erased_at;
