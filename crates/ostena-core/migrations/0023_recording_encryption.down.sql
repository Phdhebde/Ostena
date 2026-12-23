-- Back to the previous migration (ADR-0011, reversible migrations): the
-- wrapped keys go, and with them the means to read the encrypted files,
-- which stay as they are on disk (still checked by their seals). Take a
-- backup of the database before going down.

ALTER TABLE session_transcript
    DROP CONSTRAINT session_transcript_key_destroyed_once,
    DROP CONSTRAINT session_transcript_key_with_kid,
    DROP COLUMN key_destroyed_at,
    DROP COLUMN key_kid,
    DROP COLUMN wrapped_key;
