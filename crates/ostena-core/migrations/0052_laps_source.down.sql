-- The previous version would have the gateways look for a local password:
-- refused while an account is declared in LAPS.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM target_account WHERE secret_source = 'laps') THEN
        RAISE EXCEPTION 'des comptes ont leur mot de passe dans LAPS : ostena core account source … local';
    END IF;
END
$$;

ALTER TABLE target_account
    DROP CONSTRAINT target_account_secret_source_check,
    ADD CONSTRAINT target_account_secret_source_check
        CHECK (secret_source IN ('local', 'vault'));
