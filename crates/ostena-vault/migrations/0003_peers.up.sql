-- The clients of the vault and the authority that certifies them (ADR-0038,
-- sections 3 and 4).

-- The certification authority, drawn by the first unsealing that finds
-- none: certificate in clear, key sealed under master key `kid`, so
-- certificates are issued only while the vault is open.
CREATE TABLE authority (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    certificate bytea NOT NULL,
    kid bytea NOT NULL REFERENCES master_key,
    sealed bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- A core or an agent: exact JSON bytes and their tag under master key
-- `kid`, as a sheet. Who writes in this table cannot make a client. A
-- revoked one has no tag left: a revocation needs no master key (it works on
-- a sealed vault) and is not undone by erasing its date.
CREATE TABLE peer (
    id uuid PRIMARY KEY,
    body bytea NOT NULL,
    kid bytea NOT NULL CHECK (octet_length(kid) = 8),
    tag bytea,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((revoked_at IS NULL) = (tag IS NOT NULL))
);

GRANT SELECT, INSERT, UPDATE (kid, sealed) ON authority TO ostena_vault_app;
GRANT SELECT, INSERT, UPDATE (body, kid, tag, revoked_at) ON peer TO ostena_vault_app;
