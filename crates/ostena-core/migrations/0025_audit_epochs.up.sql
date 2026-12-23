-- Epochs of the audit chain (ADR-0034): a closed epoch, exported and
-- compared with its export, is retired from these tables by the owner of
-- the schema (`ostena core audit epoch retire`), the oldest first. What
-- remains starts with the next epoch, anchored on the closing head of the
-- retired one, which is kept although the record it covers is gone.
--
-- The service role keeps SELECT and INSERT only (ADR-0011): it cannot
-- delete anything here, whatever the triggers say. The triggers stop the
-- owner's mistakes: a deletion is only accepted in a transaction that set
-- `ostena.audit_retire_through` to the last seq of the epoch retired, and
-- only below it; updates and truncations stay refused.

-- The closing head of a retired epoch covers a record that is gone.
ALTER TABLE audit_head DROP CONSTRAINT audit_head_record_seq_fkey;

CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    through bigint;
BEGIN
    IF TG_OP = 'DELETE' THEN
        through := nullif(current_setting('ostena.audit_retire_through', true), '')::bigint;
        -- One table per branch: PL/pgSQL resolves every field of an
        -- expression, and the two tables do not have the same columns.
        IF through IS NOT NULL THEN
            IF TG_TABLE_NAME = 'audit_record' THEN
                IF OLD.seq <= through THEN
                    RETURN OLD;
                END IF;
            ELSIF OLD.record_seq < through THEN
                RETURN OLD;
            END IF;
        END IF;
    END IF;
    RAISE EXCEPTION 'table % en ajout seul : % refusé', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

-- A new head covers a record that exists (what the foreign key checked).
CREATE OR REPLACE FUNCTION audit_head_next() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    expected bigint;
    tip bigint;
BEGIN
    SELECT coalesce(max(head_no), 0) + 1 INTO expected FROM audit_head;
    SELECT coalesce(max(seq), 0) INTO tip FROM audit_record;
    IF NEW.head_no <> expected THEN
        RAISE EXCEPTION 'audit_head : tête % au lieu de %', NEW.head_no, expected
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.record_seq > tip THEN
        RAISE EXCEPTION 'audit_head : seq couvert % au-delà du bout %', NEW.record_seq, tip
            USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM audit_record WHERE seq = NEW.record_seq) THEN
        RAISE EXCEPTION 'audit_head : enregistrement couvert % absent', NEW.record_seq
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN NEW;
END;
$$;
