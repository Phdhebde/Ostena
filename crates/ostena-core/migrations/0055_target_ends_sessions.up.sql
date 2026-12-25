-- The target ends its Windows sessions itself, by its own policy, where the
-- agent cannot (ADR-0026, section 8): no Kerberos or no port 445. The core
-- then keeps the account of that machine from anyone else for a while.
ALTER TABLE resource
    ADD COLUMN rdp_target_ends_sessions boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT resource_rdp_target_ends_sessions
        CHECK (NOT rdp_target_ends_sessions OR rdp_port IS NOT NULL);

-- Unix seconds, clock of the core: until then, the target may still hold the
-- Windows session of this ended session. NULL: the agent logged it off.
ALTER TABLE access_session ADD COLUMN target_free_at bigint;
CREATE INDEX access_session_target_free ON access_session (target_free_at)
    WHERE target_free_at IS NOT NULL;

-- The service (ADR-0011, roles); it already updates access_session.
GRANT UPDATE (rdp_target_ends_sessions) ON resource TO ostena_app;
