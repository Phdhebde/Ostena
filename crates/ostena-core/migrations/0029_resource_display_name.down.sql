-- Back to the previous migration (ADR-0011, reversible migrations): the
-- portal shows the technical names again.

-- A column privilege outlives a dropped column in the catalogue.
REVOKE UPDATE (display_name) ON resource FROM ostena_app;
ALTER TABLE resource DROP COLUMN display_name;
