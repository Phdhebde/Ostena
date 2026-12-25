-- Back to sessions nobody has to watch: refused while a setting asks for a
-- supervisor, the previous version would let them go on alone, in silence.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM supervision_requirement) THEN
        RAISE EXCEPTION 'des sessions exigent un superviseur : ostena core supervision list, puis remove';
    END IF;
END
$$;

-- The previous version does not know the bit (2048). A grant not yet used
-- no longer matches its signature: refused, and asked again.
UPDATE access_grant SET rights = rights & 2047 WHERE rights >= 2048;
ALTER TABLE access_grant
    DROP CONSTRAINT access_grant_rights_check,
    ADD CONSTRAINT access_grant_rights_check CHECK (rights >= 0 AND rights < 2048);

DROP TABLE supervision_requirement;
