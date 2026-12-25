-- A third source for the password of a target account (ADR-0049, section
-- 1): Windows LAPS. The agent reads it in the directory at each session.
-- Never a secret here.
ALTER TABLE target_account
    DROP CONSTRAINT target_account_secret_source_check,
    ADD CONSTRAINT target_account_secret_source_check
        CHECK (secret_source IN ('local', 'vault', 'laps'));
