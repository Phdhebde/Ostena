-- The names behind the audit chain (ADR-0036): a record holds a reference,
-- this table what opens it. A reference is HMAC-SHA-256(salt, person,
-- text): what is here is proved by the chain, and what is deleted here
-- cannot be found again from the chain, by anyone.
--
-- `subject`: the person the text is about, or who wrote it; NULL when the
-- event says nobody (the system account of an administrator, the address of
-- a stranger). Never a foreign key: the row of an erased account goes.
-- `first_seq`, `last_seq`: the records that use it are between them.

-- A return to migration 44 kept the table aside: without it, nothing would
-- say any more who the records written meanwhile are about.
DO $$
BEGIN
    IF to_regclass('ostena_reverted.audit_name') IS NOT NULL THEN
        ALTER TABLE ostena_reverted.audit_name SET SCHEMA public;
        DROP SCHEMA ostena_reverted;
        -- The accounts erased meanwhile.
        DELETE FROM audit_name n
         WHERE n.subject IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM app_user u
                            WHERE u.id = n.subject AND u.erased_at IS NULL);
    ELSE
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
    END IF;
END;
$$;

-- The service deletes only the names of an account already erased; the owner
-- of the schema, those that only the epoch it retires uses (ADR-0034).
CREATE FUNCTION audit_name_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    through bigint;
BEGIN
    through := nullif(current_setting('ostena.audit_retire_through', true), '')::bigint;
    IF OLD.last_seq <= through
       OR (OLD.subject IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM public.app_user u
                            WHERE u.id = OLD.subject AND u.erased_at IS NULL)) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_name : only the names of an erased account, or of a retired epoch, are deleted'
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_name_deletion BEFORE DELETE ON audit_name
    FOR EACH ROW EXECUTE FUNCTION audit_name_deletion();

GRANT SELECT, INSERT, UPDATE (last_seq), DELETE ON audit_name TO ostena_app;
