-- Encryption of the recordings at rest (ADR-0035).
--
-- Each transcript or recording written with `core.ssh.recording_key` is
-- encrypted under a key of its own, stored here wrapped by the master key
-- of the core (`wrapped_key`, 61 bytes) with the identifier of that master
-- key (`key_kid`). The wrapped key is never in the file: a copy of the file
-- alone does not open. The row is inserted with its wrapped key before the
-- file is created.
--
-- Crypto-erasure: the purge (ADR-0033) clears `wrapped_key` and sets
-- `key_destroyed_at` in the transaction that writes `recording.purged`;
-- from then on no copy of the file can be decrypted.
--
-- A row without a wrapped key and never destroyed is a recording in clear
-- (written before this migration, or in development without the key).

ALTER TABLE session_transcript
    ADD COLUMN wrapped_key      bytea  CHECK (octet_length(wrapped_key) = 61),
    ADD COLUMN key_kid          text   CHECK (key_kid ~ '^[0-9a-f]{16}$'),
    ADD COLUMN key_destroyed_at bigint CHECK (key_destroyed_at > 0),
    ADD CONSTRAINT session_transcript_key_with_kid
        CHECK ((wrapped_key IS NULL OR key_kid IS NOT NULL)
               AND (key_destroyed_at IS NULL OR key_kid IS NOT NULL)),
    ADD CONSTRAINT session_transcript_key_destroyed_once
        CHECK (key_destroyed_at IS NULL OR (wrapped_key IS NULL AND purged_at IS NOT NULL));
