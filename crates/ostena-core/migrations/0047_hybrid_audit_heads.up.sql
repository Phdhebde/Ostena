-- Heads of the audit chain in double signature, ECDSA P-256 and ML-DSA-65
-- (ADR-0044): 3499 bytes, next to the heads v1 of 182 bytes.
-- ostena_audit::HEAD_LEN and HEAD_V2_LEN.

ALTER TABLE audit_head DROP CONSTRAINT audit_head_body_check;
ALTER TABLE audit_head ADD CONSTRAINT audit_head_body_check
    CHECK (length(body) IN (182, 3499));
