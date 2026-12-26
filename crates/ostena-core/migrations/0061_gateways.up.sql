-- What the portal tells of the machines of a gateway group (ADR-0053): a
-- name to read, and what the core last saw of them. The link itself is
-- known by the running core only.
ALTER TABLE agent
    ADD COLUMN display_name text
        CHECK (char_length(display_name) BETWEEN 1 AND 64 AND display_name !~ '[[:cntrl:]]'),
    ADD COLUMN last_version text
        CHECK (char_length(last_version) BETWEEN 1 AND 128 AND last_version !~ '[[:cntrl:]]'),
    ADD COLUMN last_address text
        CHECK (char_length(last_address) BETWEEN 2 AND 64 AND last_address !~ '[[:cntrl:]]'),
    ADD COLUMN last_seen_at bigint CHECK (last_seen_at > 0);
