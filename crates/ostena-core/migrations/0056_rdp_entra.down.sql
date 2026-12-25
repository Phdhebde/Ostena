-- Nothing is opened to anyone by going back: no gateway holds a password for
-- the accounts of these machines, and Restricted Admin refuses them.
UPDATE resource SET rdp_mode = 'restricted_admin' WHERE rdp_mode = 'entra';
ALTER TABLE resource
    DROP CONSTRAINT resource_rdp_entra,
    DROP CONSTRAINT resource_rdp_mode_check,
    ADD CONSTRAINT resource_rdp_mode_check
        CHECK (rdp_mode IN ('delegation', 'restricted_admin'));
