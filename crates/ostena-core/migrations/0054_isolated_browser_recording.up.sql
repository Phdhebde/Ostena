-- Recording of the web applications in an isolated browser (ADR-0013): one
-- Matroska file with the images the person saw and the lines of the journal
-- of its requests, `<session>.mkv`. For it, `events` counts both and
-- `output_bytes` the bytes of the images. The search reads its requests
-- (ADR-0046).

ALTER TABLE session_transcript DROP CONSTRAINT session_transcript_format_check;
ALTER TABLE session_transcript
    ADD CONSTRAINT session_transcript_format_check
        CHECK (format IN ('asciicast', 'mkv', 'web-jsonl', 'mkv-web'));

DROP INDEX session_transcript_to_index;
CREATE INDEX session_transcript_to_index ON session_transcript (sealed_at DESC)
    WHERE indexed_at IS NULL AND purged_at IS NULL AND state <> 'recording'
      AND format IN ('asciicast', 'web-jsonl', 'mkv-web');
