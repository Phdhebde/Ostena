-- Administration of the people in the portal (ADR-0052).

-- A role given although it is incompatible with another one of the account,
-- by an administrator who was told so (POL-E006). At its start in
-- production, the core refuses only the cumulations that nobody accepted.
ALTER TABLE user_role ADD COLUMN accepted boolean NOT NULL DEFAULT false;
GRANT UPDATE (accepted) ON user_role TO ostena_app;

-- Why the account was disabled, shown on its page. The audit chain holds
-- its length and keyed hash only.
ALTER TABLE app_user
    ADD COLUMN disabled_reason text CHECK (char_length(disabled_reason) BETWEEN 1 AND 256
                                           AND disabled_reason !~ '[[:cntrl:]]'),
    ADD CONSTRAINT app_user_disabled_reason_state
        CHECK (disabled_reason IS NULL OR (state = 'disabled' AND erased_at IS NULL));

-- The name of a group as people read it, and who created it in the portal.
-- `created_by` is NULL for a group made by the rules of a source.
ALTER TABLE user_group
    ADD COLUMN display_name text CHECK (char_length(display_name) BETWEEN 1 AND 64
                                        AND display_name !~ '[[:cntrl:]]'),
    ADD COLUMN created_by   text CHECK (char_length(created_by) BETWEEN 1 AND 128);

-- The link by which a person chooses their password and pairs their
-- authenticator application. One per account; it is deleted when it is
-- used, replaced, or when the account is disabled.
CREATE TABLE user_invitation (
    user_id        uuid        PRIMARY KEY REFERENCES app_user (id),
    -- SHA-256 of the token (256 random bits); the token is never stored.
    token_sha256   bytea       NOT NULL UNIQUE CHECK (length(token_sha256) = 32),
    -- Sealed under core.login.totp_key, bound to the user.
    totp_secret    bytea       NOT NULL CHECK (length(totp_secret) BETWEEN 49 AND 61),
    totp_algorithm text        NOT NULL CHECK (totp_algorithm IN ('sha1', 'sha256')),
    created_by     text        NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 128),
    created_at     timestamptz NOT NULL DEFAULT now(),
    -- Unix seconds.
    expires_at     bigint      NOT NULL CHECK (expires_at > 0)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON user_invitation TO ostena_app;
