-- The certificates of the SSH sessions (ADR-0038, section 11).

-- The authority that the SSH targets trust (`TrustedUserCAKeys`), drawn by
-- the first unsealing that finds none: public half in clear, private half
-- sealed under master key `kid`. Another one than the authority of the
-- clients of the vault, and than the one of the core for its users.
CREATE TABLE ssh_authority (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    public bytea NOT NULL CHECK (octet_length(public) = 65),
    kid bytea NOT NULL REFERENCES master_key,
    sealed bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE (kid, sealed) ON ssh_authority TO ostena_vault_app;

-- An account of a resource may have a password (RDP, VNC) and be reached by
-- certificate (SSH): one sheet in use of each type. 1: password, 2: SSH
-- certificate, as ostena_vault::sheet::Kind.
ALTER TABLE secret_account ADD COLUMN kind smallint NOT NULL DEFAULT 1 CHECK (kind IN (1, 2));
ALTER TABLE secret_account ALTER COLUMN kind DROP DEFAULT;
ALTER TABLE secret_account DROP CONSTRAINT secret_account_pkey;
ALTER TABLE secret_account ADD PRIMARY KEY (resource, account, kind);
