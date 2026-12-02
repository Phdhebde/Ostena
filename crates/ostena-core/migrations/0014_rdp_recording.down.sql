-- Back to the previous migration (ADR-0011, reversible migrations): the
-- rows of RDP recordings go (their seals stay in the audit chain, their
-- files in the directory), then the column.

DELETE FROM session_transcript WHERE format = 'mkv';
ALTER TABLE session_transcript DROP CONSTRAINT session_transcript_mkv_no_command;
ALTER TABLE session_transcript DROP COLUMN format;
