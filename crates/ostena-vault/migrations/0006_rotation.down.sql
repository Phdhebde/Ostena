-- A rotation in progress may have changed a password: only this version
-- knows which of the two is the valid one.
DO $$
BEGIN
    IF EXISTS (SELECT FROM rotation WHERE stage IS NOT NULL) THEN
        RAISE EXCEPTION 'une rotation est en cours ou en incident : terminez-la (ostena vault rotation status)';
    END IF;
END
$$;
-- The sheets with a rotation, and those of rotation accounts, are unknown to
-- a former version, which shows them as altered.
REVOKE DELETE ON secret_version FROM ostena_vault_app;
DROP TABLE secret_use;
DROP TABLE rotation;
