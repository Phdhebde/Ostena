-- A former version neither reads a head in double signature nor may go on
-- with P-256 alone after one (ADR-0044): refused once the key is hybrid.
DO $$
BEGIN
    IF EXISTS (SELECT FROM audit_head WHERE octet_length(body) <> 182)
       OR EXISTS (SELECT FROM audit_signing_key WHERE octet_length(public) <> 65) THEN
        RAISE EXCEPTION 'retour impossible : le journal du coffre a des têtes en double signature, que la version antérieure ne sait ni lire ni poursuivre ; restaurer une sauvegarde d''avant le changement de clé';
    END IF;
END
$$;
REVOKE UPDATE (public) ON audit_signing_key FROM ostena_vault_app;
DROP TRIGGER audit_signing_key_upgrade_only ON audit_signing_key;
DROP FUNCTION audit_signing_key_upgrade_only();
ALTER TABLE audit_signing_key DROP CONSTRAINT audit_signing_key_public_check;
ALTER TABLE audit_signing_key
    ADD CONSTRAINT audit_signing_key_public_check CHECK (octet_length(public) = 65);
ALTER TABLE audit_head DROP CONSTRAINT audit_head_body_check;
ALTER TABLE audit_head
    ADD CONSTRAINT audit_head_body_check CHECK (octet_length(body) = 182);
