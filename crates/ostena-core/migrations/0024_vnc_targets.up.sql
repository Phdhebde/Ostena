-- VNC targets of the inventory and the channel of the native VNC listener
-- (ADR-0029, PR 6b).
--
-- A resource is served by VNC once `vnc_port` is set; the agent then opens
-- the session towards `host:vnc_port`. `vnc_security` says how, decided by
-- the inventory and never by the target: `vencrypt` (VeNCrypt X.509 only,
-- the certificate pinned by `vnc_certificate_sha256` or validated by the
-- PKI of the agent, `vnc_target_name` checked in it) or `legacy` (only the
-- types of `vnc_legacy`, an accepted deviation logged at every session).
-- `vnc_credentials` says what the agent plays: nothing, the password of the
-- account, or the account and its password; the secret stays on the agent.
-- The settings are written with the resource: the service role gets no new
-- privilege.
--
-- A grant of channel `vnc-native` is asked from the portal
-- (`POST /api/v1/access`, `channel = vnc-native`): the user copies it as the
-- VeNCrypt password of the native listener of an agent. It is never
-- presented on the browser gateway and carries no desktop size.

ALTER TABLE resource
    ADD COLUMN vnc_port integer CHECK (vnc_port BETWEEN 1 AND 65535),
    ADD COLUMN vnc_security text CHECK (vnc_security IN ('vencrypt', 'legacy')),
    ADD COLUMN vnc_target_name text
        CHECK (octet_length(vnc_target_name) BETWEEN 1 AND 253
               AND vnc_target_name ~ '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'),
    ADD COLUMN vnc_certificate_sha256 bytea CHECK (length(vnc_certificate_sha256) = 32),
    ADD COLUMN vnc_legacy text[] NOT NULL DEFAULT '{}'
        CHECK (vnc_legacy <@ ARRAY['ard', 'vnc_auth', 'none', 'plain']::text[]
               AND cardinality(vnc_legacy) <= 4),
    ADD COLUMN vnc_credentials text CHECK (vnc_credentials IN ('none', 'password', 'account')),
    ADD CONSTRAINT resource_vnc_complete
        CHECK ((vnc_port IS NULL) = (vnc_security IS NULL)
               AND (vnc_port IS NULL) = (vnc_credentials IS NULL)
               AND (vnc_port IS NOT NULL
                    OR (vnc_target_name IS NULL AND vnc_certificate_sha256 IS NULL
                        AND cardinality(vnc_legacy) = 0))
               AND (vnc_security IS DISTINCT FROM 'vencrypt' OR cardinality(vnc_legacy) = 0)
               AND (vnc_security IS DISTINCT FROM 'legacy'
                    OR (cardinality(vnc_legacy) > 0 AND vnc_target_name IS NULL
                        AND vnc_certificate_sha256 IS NULL)));

ALTER TABLE access_grant
    DROP CONSTRAINT access_grant_channel_check,
    ADD CONSTRAINT access_grant_channel_check
        CHECK (channel IN ('cli', 'web', 'rdp-direct', 'rdp-file', 'vnc-native')),
    ADD CONSTRAINT access_grant_native_of_vnc
        CHECK (channel <> 'vnc-native' OR protocol = 'vnc');
