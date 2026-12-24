-- The rotation of the passwords (ADR-0038, section 12).

-- When to look at a sheet, and how the last attempts went. Derived: the
-- method, the version in use and the one being put into use are in the
-- sheet, which is authenticated, and which alone decides. Changed by hand,
-- a row delays a rotation or asks for one, nothing more.
CREATE TABLE rotation (
    secret uuid PRIMARY KEY REFERENCES secret,
    every_days integer CHECK (every_days > 0),
    after_session boolean NOT NULL,
    -- Copy of the stage of the sheet; none: nothing in progress.
    stage text CHECK (stage IN ('prepared', 'applying', 'incident')),
    -- Since when the version in use is in use.
    changed_at timestamptz NOT NULL DEFAULT now(),
    -- It was released since.
    used boolean NOT NULL DEFAULT false,
    -- An order of an administrator: change it, or only try it.
    ordered text CHECK (ordered IN ('rotate', 'force', 'check')),
    failures integer NOT NULL DEFAULT 0,
    not_before timestamptz NOT NULL DEFAULT now(),
    last_code text
);

-- The sessions that may still use a password: from its release to the word
-- of the core that the session ended or, without it, to its longest end.
CREATE TABLE secret_use (
    jti uuid PRIMARY KEY,
    secret uuid NOT NULL REFERENCES secret,
    ends_at timestamptz NOT NULL
);
CREATE INDEX secret_use_secret ON secret_use (secret);
CREATE INDEX secret_use_ends_at ON secret_use (ends_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON rotation TO ostena_vault_app;
GRANT SELECT, INSERT, DELETE ON secret_use TO ostena_vault_app;

-- Former versions are destroyed after a delay; never the one in use, nor
-- the one a rotation is putting into use: the service checks it on the
-- authenticated sheet, in the transaction of the record.
GRANT DELETE ON secret_version TO ostena_vault_app;
