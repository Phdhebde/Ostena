DROP TRIGGER target_account_disabled_policy ON target_account;
DROP TRIGGER resource_disabled_policy ON resource;
REVOKE DELETE ON resource, target_account FROM ostena_app;
REVOKE UPDATE (host, port, ssh_host_p256_public, gateway_group,
               rdp_port, rdp_target_name, rdp_certificate_sha256, rdp_mode,
               web_origins, web_spki_sha256, web_mode, web_tls12, web_paths,
               web_auth, web_auth_params,
               vnc_port, vnc_security, vnc_target_name, vnc_certificate_sha256,
               vnc_legacy, vnc_credentials) ON resource FROM ostena_app;
