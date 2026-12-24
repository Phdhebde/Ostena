-- Back to one file per recording: the segments closed by a takeover keep
-- their seals in the audit chain and their files, but the portal no longer
-- finds them.
DROP TABLE transcript_segment;
ALTER TABLE session_transcript
    DROP COLUMN segment,
    DROP COLUMN grace_secs;
