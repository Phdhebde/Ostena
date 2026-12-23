-- Back to a chain without retirement (ADR-0012). The foreign key is added
-- without checking the rows: the closing head of a retired epoch covers a
-- record that is gone.

CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'table % en ajout seul : % refusé', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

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
    RETURN NEW;
END;
$$;

ALTER TABLE audit_head ADD CONSTRAINT audit_head_record_seq_fkey
    FOREIGN KEY (record_seq) REFERENCES audit_record (seq) NOT VALID;
-- Checked when no epoch was retired, as before the epochs.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM audit_head h
                   WHERE NOT EXISTS (SELECT 1 FROM audit_record r WHERE r.seq = h.record_seq))
    THEN
        ALTER TABLE audit_head VALIDATE CONSTRAINT audit_head_record_seq_fkey;
    END IF;
END;
$$;
