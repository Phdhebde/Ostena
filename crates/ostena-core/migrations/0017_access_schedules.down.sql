-- Back to the previous migration (ADR-0011, reversible migrations): the
-- rules under a window would apply at any time in schema 16, wider than
-- written. They are revoked first, by the migration account; the windows
-- and the zones of the resources go.

-- Only when there are some: the statement trigger would raise the version
-- of the policy even for no row.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_rule WHERE schedule_id IS NOT NULL AND revoked_at IS NULL) THEN
        UPDATE access_rule SET revoked_at = now(), revoked_by = 'migration 0017 (retour)'
            WHERE schedule_id IS NOT NULL AND revoked_at IS NULL;
    END IF;
END;
$$;
DROP TRIGGER resource_time_zone_policy ON resource;
-- A column privilege outlives a dropped column in the catalogue.
REVOKE UPDATE (time_zone) ON resource FROM ostena_app;
ALTER TABLE resource DROP COLUMN time_zone;
ALTER TABLE access_rule
    DROP CONSTRAINT access_rule_schedule_of_allow,
    DROP COLUMN schedule_id;
DROP TABLE access_schedule_slot;
DROP TABLE access_schedule;
