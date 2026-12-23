-- Back to the previous migration (ADR-0011, reversible migrations): the
-- grants of the native VNC listener go, with the sessions opened for them
-- and their recordings; the VNC settings of the resources are dropped, the
-- resources stay.

DELETE FROM retention_hold WHERE session_id IN (
    SELECT s.id FROM access_session s JOIN access_grant g ON g.jti = s.jti
    WHERE g.channel = 'vnc-native');
DELETE FROM session_transcript WHERE session_id IN (
    SELECT s.id FROM access_session s JOIN access_grant g ON g.jti = s.jti
    WHERE g.channel = 'vnc-native');
DELETE FROM access_session WHERE jti IN (
    SELECT jti FROM access_grant WHERE channel = 'vnc-native');
DELETE FROM access_grant WHERE channel = 'vnc-native';
ALTER TABLE access_grant
    DROP CONSTRAINT access_grant_native_of_vnc,
    DROP CONSTRAINT access_grant_channel_check,
    ADD CONSTRAINT access_grant_channel_check
        CHECK (channel IN ('cli', 'web', 'rdp-direct', 'rdp-file'));
ALTER TABLE resource
    DROP CONSTRAINT resource_vnc_complete,
    DROP COLUMN vnc_credentials,
    DROP COLUMN vnc_legacy,
    DROP COLUMN vnc_certificate_sha256,
    DROP COLUMN vnc_target_name,
    DROP COLUMN vnc_security,
    DROP COLUMN vnc_port;
