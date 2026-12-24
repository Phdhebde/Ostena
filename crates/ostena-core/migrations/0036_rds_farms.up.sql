-- RDS farms (ADR-0042, section 7): the hosts a Connection Broker may send
-- the sessions of an RDP resource to, and the load balancing information
-- its first connection presents.
--
-- The agents follow a redirection only to a member declared here. A member
-- is served on `rdp_port` of the resource; `certificate_sha256` is the
-- pinned SHA-256 of its DER certificate, absent when the agents validate by
-- PKI. The core requires it when the certificate of the resource itself is
-- pinned, and bounds a farm to 64 members: both need the row of the
-- resource, which it locks.
--
-- Which members a farm has decides no access: the history of the rights
-- (migration 35) does not keep them, the audit chain does.

CREATE TABLE rdp_farm_member (
    resource_id        uuid  NOT NULL REFERENCES resource (id),
    -- Normalised by the core: lower case, no trailing dot.
    name               text  NOT NULL
        CHECK (octet_length(name) BETWEEN 1 AND 253
               AND name ~ '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$'),
    certificate_sha256 bytea CHECK (length(certificate_sha256) = 32),
    PRIMARY KEY (resource_id, name)
);

ALTER TABLE resource
    -- Printable ASCII, as the routing token of the X.224 request takes it.
    ADD COLUMN rdp_load_balance_info text
        CHECK (octet_length(rdp_load_balance_info) BETWEEN 1 AND 238
               AND rdp_load_balance_info COLLATE "C" ~ '^[ -~]+$'),
    ADD CONSTRAINT resource_rdp_load_balance_info
        CHECK (rdp_load_balance_info IS NULL OR rdp_port IS NOT NULL);

-- The service (ADR-0011, roles).
GRANT SELECT, INSERT, DELETE ON rdp_farm_member TO ostena_app;
GRANT UPDATE (certificate_sha256) ON rdp_farm_member TO ostena_app;
GRANT UPDATE (rdp_load_balance_info) ON resource TO ostena_app;
