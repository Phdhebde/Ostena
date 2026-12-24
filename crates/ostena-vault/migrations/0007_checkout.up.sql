-- A password shown to a person (ADR-0038, section 13).

-- The orders carried out: one each, whatever the core remembers.
CREATE TABLE shown_secret (
    request uuid PRIMARY KEY,
    secret uuid NOT NULL REFERENCES secret,
    shown_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX shown_secret_shown_at ON shown_secret (shown_at);

-- When the password in use, which a person has seen, is changed, sessions
-- or not. None: nobody saw it. As the rest of the table, a copy put
-- forward or back by hand changes when, never which password is in use.
ALTER TABLE rotation ADD COLUMN rotates_at timestamptz;

GRANT SELECT, INSERT, DELETE ON shown_secret TO ostena_vault_app;
