-- The administration of the destinations from the portal (ADR-0054): a
-- destination is changed, disabled, enabled again, or deleted if it never
-- served.
GRANT UPDATE (host, port, ssh_host_p256_public, gateway_group,
              rdp_port, rdp_target_name, rdp_certificate_sha256, rdp_mode,
              web_origins, web_spki_sha256, web_mode, web_tls12, web_paths,
              web_auth, web_auth_params,
              vnc_port, vnc_security, vnc_target_name, vnc_certificate_sha256,
              vnc_legacy, vnc_credentials) ON resource TO ostena_app;
-- What a session, a right or a rule names cannot be deleted: the foreign
-- keys refuse it.
GRANT DELETE ON resource, target_account TO ostena_app;

-- The core decides the open sessions again: those of a destination or an
-- account disabled now end (ADR-0031, section 6).
CREATE TRIGGER resource_disabled_policy AFTER UPDATE OF disabled_at ON resource
    FOR EACH STATEMENT EXECUTE FUNCTION policy_changed();
CREATE TRIGGER target_account_disabled_policy AFTER UPDATE OF disabled_at ON target_account
    FOR EACH STATEMENT EXECUTE FUNCTION policy_changed();
