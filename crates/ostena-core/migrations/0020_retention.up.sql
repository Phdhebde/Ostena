-- Retention and purge (ADR-0033): the core purges, past the periods of
-- `[core.retention]`, the sealed transcripts and recordings and the
-- operational rows of the sessions, except the sessions held for a
-- litigation. The audit chain is not purged here (ADR-0034, epochs).
--
-- A purged transcript or recording keeps its row until the session itself
-- is purged: `purged_at` is set in the transaction that writes its
-- `recording.purged` record (the seal of its removal), `removed_at` once
-- its file is gone from the write-once storage. A file whose removal
-- failed is removed again by the next pass.

ALTER TABLE session_transcript
    ADD COLUMN purged_at  bigint CHECK (purged_at > 0),
    ADD COLUMN removed_at bigint CHECK (removed_at > 0),
    ADD CONSTRAINT session_transcript_purged_once_sealed
        CHECK (purged_at IS NULL OR state <> 'recording'),
    ADD CONSTRAINT session_transcript_removed_once_purged
        CHECK (removed_at IS NULL OR purged_at IS NOT NULL);

CREATE INDEX session_transcript_to_purge ON session_transcript (sealed_at)
    WHERE purged_at IS NULL AND state <> 'recording';
CREATE INDEX session_transcript_to_remove ON session_transcript (purged_at)
    WHERE purged_at IS NOT NULL AND removed_at IS NULL;

-- The ends of the operational rows, for the purge.
CREATE INDEX access_session_closed ON access_session (closed_at);
CREATE INDEX access_grant_expiry ON access_grant (expires_at);
CREATE INDEX login_session_expiry ON login_session (expires_at);

-- Litigation holds (`ostena core retention hold add|remove|list`): a held
-- access session, its grant, its login session and its recording are not
-- purged. The reason is required; adding and removing a hold are written to
-- the audit chain (`retention.hold_added`, `retention.hold_removed`).
CREATE TABLE retention_hold (
    session_id uuid   PRIMARY KEY REFERENCES access_session (id),
    reason     text   NOT NULL
                      CHECK (char_length(btrim(reason)) BETWEEN 10 AND 256
                             AND reason !~ '[[:cntrl:]]'),
    -- Unix seconds.
    held_at    bigint NOT NULL CHECK (held_at > 0),
    -- Database user of the administration command.
    held_by    text   NOT NULL CHECK (char_length(held_by) BETWEEN 1 AND 128)
);

-- The service (ADR-0011, roles): the purge deletes the operational rows of
-- the sessions, which until now were never deleted. The audit chain keeps
-- its privileges (insertion only): it is the proof of the sessions, not
-- these rows. The holds are added and removed by the administration
-- commands.
GRANT DELETE ON access_session, access_grant, login_session, web_session,
    session_transcript TO ostena_app;
GRANT SELECT, INSERT, DELETE ON retention_hold TO ostena_app;
