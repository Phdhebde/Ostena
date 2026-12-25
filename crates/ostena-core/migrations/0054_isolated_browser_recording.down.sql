-- Back to the previous migration (ADR-0011, reversible migrations): the rows
-- of these recordings go, their words with them (their seals stay in the
-- audit chain, their files in the directory), then the format is narrowed
-- again.

DELETE FROM search_passage
    WHERE session_id IN (SELECT session_id FROM session_transcript WHERE format = 'mkv-web');
DELETE FROM session_transcript WHERE format = 'mkv-web';

DROP INDEX session_transcript_to_index;
CREATE INDEX session_transcript_to_index ON session_transcript (sealed_at DESC)
    WHERE indexed_at IS NULL AND purged_at IS NULL AND state <> 'recording'
      AND format IN ('asciicast', 'web-jsonl');

ALTER TABLE session_transcript DROP CONSTRAINT session_transcript_format_check;
ALTER TABLE session_transcript
    ADD CONSTRAINT session_transcript_format_check
        CHECK (format IN ('asciicast', 'mkv', 'web-jsonl'));
