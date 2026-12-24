-- The replacement of the authority of the SSH certificates (ADR-0038,
-- section 11): two authorities from its preparation to its end, one
-- otherwise. Which one signs is not said by a column, that whoever writes
-- here could change, but by the authenticated state of the replacement.
ALTER TABLE ssh_authority DROP COLUMN singleton;
ALTER TABLE ssh_authority ADD PRIMARY KEY (public);
GRANT DELETE ON ssh_authority TO ostena_vault_app;

-- The replacement in progress: JSON of ostena_vault::ssh, with its tag under
-- master key `kid`.
CREATE TABLE ssh_replacement (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    kid   bytea NOT NULL REFERENCES master_key,
    state bytea NOT NULL,
    tag   bytea NOT NULL CHECK (octet_length(tag) = 32)
);

-- What each target was seen to trust, during this replacement only. `access`:
-- SHA-256 of the machine and the account.
CREATE TABLE ssh_confirmation (
    access       bytea PRIMARY KEY CHECK (octet_length(access) = 32),
    kid          bytea NOT NULL REFERENCES master_key,
    confirmation bytea NOT NULL,
    tag          bytea NOT NULL CHECK (octet_length(tag) = 32)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ssh_replacement, ssh_confirmation TO ostena_vault_app;
