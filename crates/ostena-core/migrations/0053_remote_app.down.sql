-- The previous version would open the whole desktop instead: refused while a
-- resource opens an application.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM resource WHERE rdp_remote_app IS NOT NULL) THEN
        RAISE EXCEPTION 'des ressources ouvrent une application : ostena core resource remote-app <ressource> pour la retirer';
    END IF;
END
$$;

REVOKE UPDATE (rdp_remote_app, rdp_remote_app_arguments) ON resource FROM ostena_app;
ALTER TABLE resource
    DROP CONSTRAINT resource_rdp_remote_app_arguments,
    DROP CONSTRAINT resource_rdp_remote_app,
    DROP COLUMN rdp_remote_app_arguments,
    DROP COLUMN rdp_remote_app;
