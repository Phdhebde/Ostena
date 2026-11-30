-- RDP targets of the inventory and desktop size of their browser grants
-- (ADR-0019, PR 13c).
--
-- A resource is served by RDP once `rdp_port` is set; the agent then opens
-- the session towards `host:rdp_port`. `rdp_target_name` is the DNS name of
-- the target (TLS name, SPN `TERMSRV/…`, management channel of ADR-0026);
-- `rdp_certificate_sha256` the pinned SHA-256 of its DER certificate, absent
-- when the agents validate by PKI; `rdp_mode` delegation of the password or
-- Restricted Admin. The SSH host key stays optional: a Windows target may
-- have no SSH.
--
-- A browser grant for RDP carries the size of the desktop the portal asked
-- for, which the core sends in `session_params`.

ALTER TABLE resource
    ADD COLUMN rdp_port integer CHECK (rdp_port BETWEEN 1 AND 65535),
    ADD COLUMN rdp_target_name text
        CHECK (octet_length(rdp_target_name) BETWEEN 1 AND 253
               AND rdp_target_name ~ '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'),
    ADD COLUMN rdp_certificate_sha256 bytea CHECK (length(rdp_certificate_sha256) = 32),
    ADD COLUMN rdp_mode text CHECK (rdp_mode IN ('delegation', 'restricted_admin')),
    ADD CONSTRAINT resource_rdp_complete
        CHECK ((rdp_port IS NULL) = (rdp_mode IS NULL)
               AND (rdp_port IS NOT NULL
                    OR (rdp_target_name IS NULL AND rdp_certificate_sha256 IS NULL)));

GRANT UPDATE (rdp_port, rdp_target_name, rdp_certificate_sha256, rdp_mode)
    ON resource TO ostena_app;

ALTER TABLE access_grant
    ADD COLUMN desktop_width integer CHECK (desktop_width BETWEEN 200 AND 8192),
    ADD COLUMN desktop_height integer CHECK (desktop_height BETWEEN 200 AND 8192),
    ADD CONSTRAINT access_grant_desktop_of_rdp
        CHECK ((desktop_width IS NULL) = (desktop_height IS NULL)
               AND (desktop_width IS NULL OR (protocol = 'rdp' AND channel = 'web')));
