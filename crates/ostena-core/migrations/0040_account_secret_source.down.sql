-- Back to the previous migration (ADR-0011, reversible migrations). The
-- former core would have the gateways look for a local password again:
-- refused while an account is declared at the vault.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM target_account WHERE secret_source <> 'local') THEN
        RAISE EXCEPTION 'des comptes ont leur mot de passe au coffre : ostena core account source … local';
    END IF;
END $$;
REVOKE UPDATE (secret_source) ON target_account FROM ostena_app;
ALTER TABLE target_account DROP COLUMN secret_source;
