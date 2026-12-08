-- Journal of the web application sessions (ADR-0030, PR 7b): the row of a
-- transcript also serves the `web-jsonl-v1` journal that the agent sends on
-- the recording stream of a web session, `<session>.jsonl` in the same
-- directory, encrypted and sealed like the other recordings (ADR-0035).
--
-- For a journal, `events` counts its lines and `output_bytes` the body
-- bytes sent to the browser; `invalid_utf8` stays 0.

ALTER TABLE session_transcript DROP CONSTRAINT session_transcript_format_check;
ALTER TABLE session_transcript
    ADD CONSTRAINT session_transcript_format_check
        CHECK (format IN ('asciicast', 'mkv', 'web-jsonl'));
