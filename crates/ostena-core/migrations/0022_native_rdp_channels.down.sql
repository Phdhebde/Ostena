-- Back to the previous migration (ADR-0011, reversible migrations): the
-- grants of the native RDP server go, with the sessions opened for them and
-- their recordings; the other grants stay.

DELETE FROM retention_hold WHERE session_id IN (
    SELECT s.id FROM access_session s JOIN access_grant g ON g.jti = s.jti
    WHERE g.channel IN ('rdp-direct', 'rdp-file'));
DELETE FROM session_transcript WHERE session_id IN (
    SELECT s.id FROM access_session s JOIN access_grant g ON g.jti = s.jti
    WHERE g.channel IN ('rdp-direct', 'rdp-file'));
DELETE FROM access_session WHERE jti IN (
    SELECT jti FROM access_grant WHERE channel IN ('rdp-direct', 'rdp-file'));
DELETE FROM access_grant WHERE channel IN ('rdp-direct', 'rdp-file');
ALTER TABLE access_grant
    DROP CONSTRAINT access_grant_native_of_rdp,
    DROP CONSTRAINT access_grant_channel_check,
    ADD CONSTRAINT access_grant_channel_check CHECK (channel IN ('cli', 'web'));
