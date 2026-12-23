-- Back to the previous migration (ADR-0011, reversible migrations): the
-- rights and the rules with a limit on the files transferred would lose it
-- in schema 31, wider than written. They are revoked first, by the
-- migration account.

-- Only when there are some: the statement triggers would raise the version
-- of the policy even for no row.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_right WHERE max_file_mib IS NOT NULL AND revoked_at IS NULL) THEN
        UPDATE access_right SET revoked_at = now(), revoked_by = 'migration 0032 (retour)'
            WHERE max_file_mib IS NOT NULL AND revoked_at IS NULL;
    END IF;
    IF EXISTS (SELECT 1 FROM access_rule WHERE max_file_mib IS NOT NULL AND revoked_at IS NULL) THEN
        UPDATE access_rule SET revoked_at = now(), revoked_by = 'migration 0032 (retour)'
            WHERE max_file_mib IS NOT NULL AND revoked_at IS NULL;
    END IF;
END;
$$;
ALTER TABLE access_grant DROP COLUMN max_file_mib;
ALTER TABLE access_rule
    DROP CONSTRAINT access_rule_max_file_of_allow,
    DROP COLUMN max_file_mib;
ALTER TABLE access_right DROP COLUMN max_file_mib;
