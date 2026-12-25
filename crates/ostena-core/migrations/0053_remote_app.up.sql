-- A published application instead of the whole desktop (ADR-0048): the
-- program the agent asks the target for, `||alias` or a path, and its
-- arguments. Never a secret: the target and its administrators see them.
ALTER TABLE resource
    ADD COLUMN rdp_remote_app text
        CHECK (char_length(rdp_remote_app) BETWEEN 1 AND 260
               AND rdp_remote_app !~ '[[:cntrl:]]'),
    ADD COLUMN rdp_remote_app_arguments text
        CHECK (char_length(rdp_remote_app_arguments) BETWEEN 1 AND 2048
               AND rdp_remote_app_arguments !~ '[[:cntrl:]]'),
    ADD CONSTRAINT resource_rdp_remote_app
        CHECK (rdp_remote_app IS NULL OR rdp_port IS NOT NULL),
    ADD CONSTRAINT resource_rdp_remote_app_arguments
        CHECK (rdp_remote_app_arguments IS NULL OR rdp_remote_app IS NOT NULL);

-- The service (ADR-0011, roles).
GRANT UPDATE (rdp_remote_app, rdp_remote_app_arguments) ON resource TO ostena_app;
