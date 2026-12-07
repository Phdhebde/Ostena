-- Back to the previous migration (ADR-0011, reversible migrations): the
-- holds go, the purge marks of the transcripts too (a purged file stays
-- gone; its `recording.purged` record remains in the audit chain), and the
-- service loses the deletion of the operational rows.

REVOKE ALL ON retention_hold FROM ostena_app;
REVOKE DELETE ON access_session, access_grant, login_session, web_session,
    session_transcript FROM ostena_app;
DROP TABLE retention_hold;
DROP INDEX login_session_expiry;
DROP INDEX access_grant_expiry;
DROP INDEX access_session_closed;
DROP INDEX session_transcript_to_remove;
DROP INDEX session_transcript_to_purge;
ALTER TABLE session_transcript
    DROP CONSTRAINT session_transcript_removed_once_purged,
    DROP CONSTRAINT session_transcript_purged_once_sealed,
    DROP COLUMN removed_at,
    DROP COLUMN purged_at;
