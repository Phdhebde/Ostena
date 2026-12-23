-- Back to the previous migration (ADR-0011, reversible migrations): the
-- rows of web journals go (their seals stay in the audit chain, their files
-- in the directory), then the format is narrowed again.

DELETE FROM session_transcript WHERE format = 'web-jsonl';
ALTER TABLE session_transcript DROP CONSTRAINT session_transcript_format_check;
ALTER TABLE session_transcript
    ADD CONSTRAINT session_transcript_format_check
        CHECK (format IN ('asciicast', 'mkv'));
