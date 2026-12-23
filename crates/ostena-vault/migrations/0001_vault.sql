-- Schema of the vault (ADR-0038, sections 2, 7 and 8). Owned by
-- ostena_vault_owner, which only `ostena vault migrate` takes; the service
-- takes ostena_vault_app, which gets here the DML each table needs and
-- nothing else (as ADR-0011 for the core). Both are created by `ostena
-- vault db init`. Later migrations are reversible (`.up.sql`, `.down.sql`).
--
-- Nothing here is readable without the unseal secret but the sheets, whose
-- content (accounts, destinations) is authenticated, not hidden.

-- One row: the vault itself.
CREATE TABLE vault (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- Until then, `ostena vault init --restart` may start again.
    first_unsealed_at timestamptz
);

-- The sharings of the unseal secret: the current one and, between
-- `rekey start` and `rekey confirm`, the next one.
CREATE TABLE unseal_set (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    state text NOT NULL UNIQUE CHECK (state IN ('current', 'pending')),
    shares integer NOT NULL,
    threshold integer NOT NULL CHECK (threshold >= 2 AND threshold <= shares),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE master_key (
    kid bytea PRIMARY KEY CHECK (octet_length(kid) = 8),
    state text NOT NULL CHECK (state IN ('active', 'retiring')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX master_key_one_active ON master_key (state) WHERE state = 'active';

-- Each master key, sealed under the unseal secret of each sharing.
CREATE TABLE sealed_master_key (
    unseal_set bigint NOT NULL REFERENCES unseal_set ON DELETE CASCADE,
    kid bytea NOT NULL REFERENCES master_key ON DELETE CASCADE,
    sealed bytea NOT NULL,
    PRIMARY KEY (unseal_set, kid)
);

-- A sheet: exact JSON bytes, and their tag under master key `kid`. The
-- foreign keys to master_key keep a key that still protects something from
-- being destroyed.
CREATE TABLE secret (
    id uuid PRIMARY KEY,
    sheet bytea NOT NULL,
    kid bytea NOT NULL REFERENCES master_key,
    tag bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX secret_kid ON secret (kid);

-- Index of the sheets in use: one sheet per account of a resource. Derived
-- from the sheet, which alone is trusted.
CREATE TABLE secret_account (
    resource uuid NOT NULL,
    account text NOT NULL,
    secret uuid NOT NULL REFERENCES secret,
    PRIMARY KEY (resource, account)
);
CREATE INDEX secret_account_secret ON secret_account (secret);

CREATE TABLE secret_version (
    secret uuid NOT NULL REFERENCES secret,
    version integer NOT NULL CHECK (version > 0),
    kid bytea NOT NULL REFERENCES master_key,
    sealed bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (secret, version)
);
CREATE INDEX secret_version_kid ON secret_version (kid);

GRANT SELECT ON _sqlx_migrations TO ostena_vault_app;
GRANT SELECT, INSERT, UPDATE (id, created_at, first_unsealed_at) ON vault TO ostena_vault_app;
GRANT SELECT, INSERT, DELETE, UPDATE (state) ON unseal_set TO ostena_vault_app;
GRANT SELECT, INSERT, DELETE, UPDATE (state) ON master_key TO ostena_vault_app;
GRANT SELECT, INSERT ON sealed_master_key TO ostena_vault_app;
GRANT SELECT, INSERT, UPDATE (sheet, kid, tag) ON secret TO ostena_vault_app;
GRANT SELECT, INSERT, DELETE ON secret_account TO ostena_vault_app;
-- No DELETE: a version is never lost by the service (rotation, PR 11, will
-- bring its own rule).
GRANT SELECT, INSERT, UPDATE (kid, sealed) ON secret_version TO ostena_vault_app;
