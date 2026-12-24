-- Two copies of the recordings (ADR-0041, section 8).
--
-- `copied_to` names the storage of the other node that has the sealed file,
-- checked against its seal; NULL, or another storage than the one of today:
-- to copy. A disk replaced has another identifier, hence everything is
-- copied again.
--
-- `recording_peer` is the storage that the active core was last joined to.
-- Both stay empty on a single node.

ALTER TABLE session_transcript
    ADD COLUMN copied_to bytea CHECK (octet_length(copied_to) = 16),
    ADD CONSTRAINT session_transcript_copied_once_sealed
        CHECK (copied_to IS NULL OR state <> 'recording');

CREATE TABLE recording_peer (
    id        boolean     PRIMARY KEY DEFAULT true CHECK (id),
    store     bytea       NOT NULL CHECK (octet_length(store) = 16),
    linked_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE ON recording_peer TO ostena_app;
