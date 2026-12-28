-- The update of the agents from the portal (ADR-0063): the signed file that
-- an administrator deposits, and the last order given to each machine.

CREATE TABLE agent_release (
    id uuid PRIMARY KEY,
    version text NOT NULL
        CHECK (char_length(version) BETWEEN 1 AND 64 AND version !~ '[[:cntrl:]]'),
    -- Time of the source: a machine only takes a higher one.
    serial bigint NOT NULL CHECK (serial > 0),
    -- The manifest, its signature and the description, as in the file.
    head bytea NOT NULL CHECK (octet_length(head) BETWEEN 1 AND 32768),
    platforms text[] NOT NULL,
    size bigint NOT NULL CHECK (size > 0),
    added_by text NOT NULL,
    added_at bigint NOT NULL CHECK (added_at > 0),
    -- Whether the core knows the key that signed it.
    signature_checked boolean NOT NULL,
    -- Every package is there, with its signed digest.
    complete boolean NOT NULL DEFAULT false
);
-- One file is offered, and one is being deposited.
CREATE UNIQUE INDEX agent_release_complete ON agent_release (complete);

-- The packages one after the other, in pieces of 32 KiB: what one message
-- carries.
CREATE TABLE agent_release_chunk (
    release_id uuid NOT NULL REFERENCES agent_release (id) ON DELETE CASCADE,
    position integer NOT NULL CHECK (position >= 0),
    data bytea NOT NULL CHECK (octet_length(data) BETWEEN 1 AND 32768),
    PRIMARY KEY (release_id, position)
);
-- Already compressed.
ALTER TABLE agent_release_chunk ALTER COLUMN data SET STORAGE EXTERNAL;

-- What a machine says of itself.
ALTER TABLE agent
    ADD COLUMN release_told_at bigint CHECK (release_told_at > 0),
    ADD COLUMN release_version text
        CHECK (char_length(release_version) BETWEEN 1 AND 64 AND release_version !~ '[[:cntrl:]]'),
    ADD COLUMN release_serial bigint CHECK (release_serial > 0),
    ADD COLUMN release_platform text
        CHECK (char_length(release_platform) BETWEEN 1 AND 64
               AND release_platform !~ '[[:cntrl:]]'),
    ADD COLUMN update_code text CHECK (update_code ~ '^AGU-E[0-9]{3}$'),
    ADD COLUMN update_detail text CHECK (char_length(update_detail) <= 1000),
    -- When its installer last ended, by the clock of the machine: only
    -- compared with itself, to tell a new run from an old one.
    ADD COLUMN update_last_run bigint;

-- The last order of each machine; the earlier ones are in the audit chain.
CREATE TABLE agent_update (
    agent_id uuid PRIMARY KEY REFERENCES agent (id),
    -- What was ordered together: a failure stops the rest.
    batch uuid NOT NULL,
    position integer NOT NULL,
    release_id uuid REFERENCES agent_release (id) ON DELETE SET NULL,
    version text NOT NULL,
    serial bigint NOT NULL,
    when_idle boolean NOT NULL,
    state text NOT NULL DEFAULT 'waiting'
        CHECK (state IN ('waiting', 'sent', 'installing', 'done', 'failed', 'cancelled')),
    code text CHECK (code ~ '^AGU-E[0-9]{3}$'),
    detail text CHECK (char_length(detail) <= 1000),
    ordered_by text NOT NULL,
    ordered_at bigint NOT NULL CHECK (ordered_at > 0),
    -- The last sign of life since it was sent.
    news_at bigint,
    -- `agent.update_last_run` when it was sent.
    previous_run bigint,
    finished_at bigint
);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent_release, agent_release_chunk, agent_update
    TO ostena_app;
