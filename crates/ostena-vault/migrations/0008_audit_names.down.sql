-- Back to a journal that holds the names (ADR-0036). The references already
-- written open no more: refused as long as there are some, since nothing
-- would say who these records are about. To give the names up: DELETE FROM
-- audit_name before.
DO $$
BEGIN
    IF EXISTS (SELECT FROM audit_name) THEN
        RAISE EXCEPTION 'le journal tient des références à la table audit_name : les noms seraient perdus';
    END IF;
END
$$;
DROP TABLE audit_name;
