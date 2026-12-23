-- Removes the journal, records included: export it before.
DROP TABLE audit_signing_key;
DROP TABLE audit_head;
DROP TABLE audit_record;
DROP FUNCTION audit_head_next();
DROP FUNCTION audit_record_next();
DROP FUNCTION audit_append_only();
