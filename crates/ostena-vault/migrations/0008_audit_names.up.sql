-- The names behind the journal (ADR-0036): a record holds a reference, this
-- table what opens it: HMAC-SHA-256(salt, person, text). What is here is
-- proved by the chain; what is deleted here cannot be found again from the
-- chain, by anyone.
--
-- `subject`: the person the text is about, by the UUID the core gives them;
-- NULL when the event says nobody. The journal of the vault names the
-- accounts of the sheets, the administrators (uid) and addresses.
-- `first_seq`, `last_seq`: the records that use it are between them.
CREATE TABLE audit_name (
    reference bytea  PRIMARY KEY CHECK (octet_length(reference) = 32),
    salt      bytea  NOT NULL CHECK (octet_length(salt) = 32),
    subject   uuid,
    -- ostena_audit::record::MAX_TEXT_LEN.
    text      text   NOT NULL CHECK (octet_length(text) <= 1024),
    first_seq bigint NOT NULL CHECK (first_seq >= 1),
    last_seq  bigint NOT NULL CHECK (last_seq >= first_seq)
);
-- One reference for a text about a person: the events correlate.
CREATE UNIQUE INDEX audit_name_text ON audit_name (subject, text) NULLS NOT DISTINCT;

-- The service never deletes one: only the owner of the schema does, on the
-- decision of an administrator.
GRANT SELECT, INSERT, UPDATE (last_seq) ON audit_name TO ostena_vault_app;
