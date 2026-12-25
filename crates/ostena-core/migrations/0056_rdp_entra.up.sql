-- A machine joined to Entra ID, where the user signs in at each session
-- (ADR-0049, section 3): known by the name Entra ID gives it.
ALTER TABLE resource
    DROP CONSTRAINT resource_rdp_mode_check,
    ADD CONSTRAINT resource_rdp_mode_check
        CHECK (rdp_mode IN ('delegation', 'restricted_admin', 'entra')),
    ADD CONSTRAINT resource_rdp_entra
        CHECK (rdp_mode IS DISTINCT FROM 'entra' OR rdp_target_name IS NOT NULL);
