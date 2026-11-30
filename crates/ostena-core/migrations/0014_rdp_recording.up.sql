-- Recordings of RDP sessions (ADR-0023, PR 14b): the row of a transcript
-- also serves an RDP recording, a Matroska file written by the agent,
-- `<session>.mkv` in the same directory. Its format follows the protocol
-- of the session; every row before this migration is an asciicast.
--
-- For a recording, `events` counts the messages relayed and `output_bytes`
-- the bytes of its H.264 track; `invalid_utf8` stays 0.

ALTER TABLE session_transcript
    ADD COLUMN format text NOT NULL DEFAULT 'asciicast'
        CHECK (format IN ('asciicast', 'mkv'));

-- A recording has no command.
ALTER TABLE session_transcript
    ADD CONSTRAINT session_transcript_mkv_no_command
        CHECK (format = 'asciicast' OR command_hmac IS NULL);
