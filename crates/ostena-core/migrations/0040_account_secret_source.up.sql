-- Who keeps the password of a target account (ADR-0038, section 10): the
-- gateways, in a file of their own, or the vault. The core tells the agent
-- with the parameters of each session, and there is no fallback from one
-- to the other. Never a secret here.

ALTER TABLE target_account
    ADD COLUMN secret_source text NOT NULL DEFAULT 'local'
        CHECK (secret_source IN ('local', 'vault'));

-- The service (ADR-0011, roles).
GRANT UPDATE (secret_source) ON target_account TO ostena_app;
