-- Heads of the journal in double signature, ECDSA P-256 and ML-DSA-65
-- (ADR-0044): 3499 bytes, for 182 with P-256 alone; public key of 2025
-- bytes, for 65. A vault that signs with a P-256 key goes on until an
-- administrator replaces it (ostena vault audit upgrade-key).
ALTER TABLE audit_head DROP CONSTRAINT audit_head_body_check;
ALTER TABLE audit_head
    ADD CONSTRAINT audit_head_body_check CHECK (octet_length(body) IN (182, 3499));
ALTER TABLE audit_signing_key DROP CONSTRAINT audit_signing_key_public_check;
ALTER TABLE audit_signing_key
    ADD CONSTRAINT audit_signing_key_public_check CHECK (octet_length(public) IN (65, 2025));
-- The service may replace the public half, but for that change alone: a P-256
-- key by a hybrid one, never the other way nor a hybrid key by another.
CREATE FUNCTION audit_signing_key_upgrade_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF octet_length(OLD.public) = 65 AND octet_length(NEW.public) = 2025 THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'clé du journal : seul le passage de P-256 à la double signature est admis'
        USING ERRCODE = 'insufficient_privilege';
END
$$;
CREATE TRIGGER audit_signing_key_upgrade_only
    BEFORE UPDATE OF public ON audit_signing_key
    FOR EACH ROW EXECUTE FUNCTION audit_signing_key_upgrade_only();
GRANT UPDATE (public) ON audit_signing_key TO ostena_vault_app;
