-- A former version knows one authority only. Refused during a replacement,
-- which has to be finished or cancelled first (ostena vault ssh-ca status).
DO $$
BEGIN
    IF EXISTS (SELECT FROM ssh_replacement) OR (SELECT count(*) FROM ssh_authority) > 1 THEN
        RAISE EXCEPTION 'remplacement de l''autorité SSH en cours : ostena vault ssh-ca withdraw ou cancel d''abord';
    END IF;
END
$$;
DROP TABLE ssh_confirmation;
DROP TABLE ssh_replacement;
REVOKE DELETE ON ssh_authority FROM ostena_vault_app;
ALTER TABLE ssh_authority DROP CONSTRAINT ssh_authority_pkey;
ALTER TABLE ssh_authority
    ADD COLUMN singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton);
