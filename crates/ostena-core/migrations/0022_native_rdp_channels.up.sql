-- Channels of the native RDP server (ADR-0028).
--
-- A grant of channel `rdp-direct` is asked from the portal
-- (`POST /api/v1/access`, `channel = rdp-direct`) and pushed to the
-- connected agents of its group: the native client presents it as the
-- password of `account#resource` on the direct door of an agent. It is
-- never presented on the browser gateway (`presented_at` stays null) and
-- carries no desktop size: the native client chooses its own. The channel
-- `rdp-file` is reserved for the signed `.rdp` files (ADR-0028, PR 8c).
-- Both serve RDP only.

ALTER TABLE access_grant
    DROP CONSTRAINT access_grant_channel_check,
    ADD CONSTRAINT access_grant_channel_check
        CHECK (channel IN ('cli', 'web', 'rdp-direct', 'rdp-file')),
    ADD CONSTRAINT access_grant_native_of_rdp
        CHECK (channel NOT IN ('rdp-direct', 'rdp-file') OR protocol = 'rdp');
