-- A recording taken over by another core goes on in a new file (ADR-0041,
-- section 8).
--
-- `session_transcript` stays the row of the recording: its key, its seal
-- and its copy are those of the file being written, then of the last one,
-- the rank of which is `segment`. The files before it, closed by a takeover,
-- have their own row in `transcript_segment`, written in the transaction
-- that seals them and moves `segment` on: a file is closed once.

ALTER TABLE session_transcript
    ADD COLUMN segment integer NOT NULL DEFAULT 1 CHECK (segment BETWEEN 1 AND 65535),
    -- How long the agent may take to resume its stream, in seconds, as it
    -- announced; NULL: before this migration, or not resumable.
    ADD COLUMN grace_secs integer CHECK (grace_secs BETWEEN 1 AND 300);

CREATE TABLE transcript_segment (
    session_id       uuid    NOT NULL REFERENCES session_transcript (session_id)
                             ON DELETE CASCADE,
    segment          integer NOT NULL CHECK (segment BETWEEN 1 AND 65534),
    sealed_at        bigint  NOT NULL CHECK (sealed_at > 0),
    -- Both absent when nothing of it was kept on this node.
    sha256           bytea   CHECK (octet_length(sha256) = 32),
    size             bigint  CHECK (size >= 0),
    -- As in `session_transcript` (ADR-0035): cleared by the purge.
    wrapped_key      bytea   CHECK (octet_length(wrapped_key) = 61),
    key_kid          text    NOT NULL CHECK (key_kid ~ '^[0-9a-f]{16}$'),
    key_destroyed_at bigint  CHECK (key_destroyed_at > 0),
    copied_to        bytea   CHECK (octet_length(copied_to) = 16),
    PRIMARY KEY (session_id, segment),
    CHECK ((sha256 IS NULL) = (size IS NULL)),
    CHECK ((wrapped_key IS NULL) = (key_destroyed_at IS NOT NULL))
);

-- The purge deletes the segments with the row of their recording.
GRANT SELECT, INSERT, UPDATE ON transcript_segment TO ostena_app;
