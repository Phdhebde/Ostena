-- The grants already served (ADR-0038, section 5): one secret per grant,
-- even against a core and an agent that lie together. Written in the
-- transaction of `secret.released`, before the secret leaves.
CREATE TABLE released_grant (
    jti uuid PRIMARY KEY,
    -- Who got the secret: for the limits per agent.
    agent uuid NOT NULL,
    released_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- One hour after the end of the grant: it is refused by then, and the
    -- limits per hour still count it.
    keep_until timestamptz NOT NULL,
    CHECK (keep_until > released_at)
);
CREATE INDEX released_grant_released_at ON released_grant (released_at);
CREATE INDEX released_grant_keep_until ON released_grant (keep_until);

-- Never changed: read, added, then deleted once of no more use.
GRANT SELECT, INSERT, DELETE ON released_grant TO ostena_vault_app;
