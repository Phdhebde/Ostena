-- Nothing is opened to anyone by going back: the agent logs the sessions off
-- itself again, and refuses the targets where it cannot.
DROP INDEX access_session_target_free;
ALTER TABLE access_session DROP COLUMN target_free_at;

REVOKE UPDATE (rdp_target_ends_sessions) ON resource FROM ostena_app;
ALTER TABLE resource
    DROP CONSTRAINT resource_rdp_target_ends_sessions,
    DROP COLUMN rdp_target_ends_sessions;
