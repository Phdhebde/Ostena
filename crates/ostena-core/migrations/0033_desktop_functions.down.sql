-- Back to the previous migration (ADR-0011, reversible migrations): schema
-- 32 grants no function to a desktop. They are taken from the rights and
-- the rules; a rule that only refused some of them goes, nothing being left
-- to refuse.

-- Only when there are some: the statement triggers would raise the version
-- of the policy even for no row.
DO $$
DECLARE
    gone constant text[] := ARRAY['clipboard-to-target', 'clipboard-from-target',
                                  'drive-redirection'];
BEGIN
    IF EXISTS (SELECT 1 FROM access_right WHERE functions && gone) THEN
        UPDATE access_right
            SET functions = ARRAY(SELECT f FROM unnest(functions) f WHERE f <> ALL (gone))
            WHERE functions && gone;
    END IF;
    IF EXISTS (SELECT 1 FROM access_rule WHERE functions && gone) THEN
        -- The trigger of migration 30 keeps the service from deleting a
        -- rule in force; this is the migration account.
        ALTER TABLE access_rule DISABLE TRIGGER access_rule_deletion;
        DELETE FROM access_rule WHERE effect = 'deny_functions' AND functions <@ gone;
        ALTER TABLE access_rule ENABLE TRIGGER access_rule_deletion;
        UPDATE access_rule
            SET functions = ARRAY(SELECT f FROM unnest(functions) f WHERE f <> ALL (gone))
            WHERE functions && gone;
    END IF;
END;
$$;

ALTER TABLE access_right
    DROP CONSTRAINT access_right_functions_check,
    ADD CONSTRAINT access_right_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding', 'upload', 'download', 'write']::text[]
               AND cardinality(functions) <= 7);
ALTER TABLE access_rule
    DROP CONSTRAINT access_rule_functions_check,
    ADD CONSTRAINT access_rule_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding', 'upload', 'download', 'write']::text[]
               AND cardinality(functions) <= 7);
