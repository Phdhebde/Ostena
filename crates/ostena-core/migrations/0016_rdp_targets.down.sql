-- Back to the previous migration (ADR-0011, reversible migrations): the RDP
-- grants go, with the sessions opened for them; the RDP settings of the
-- resources are dropped, the resources stay.

DELETE FROM session_transcript WHERE session_id IN (
    SELECT s.id FROM access_session s JOIN access_grant g ON g.jti = s.jti
    WHERE g.protocol = 'rdp');
DELETE FROM access_session WHERE jti IN (SELECT jti FROM access_grant WHERE protocol = 'rdp');
DELETE FROM access_grant WHERE protocol = 'rdp';
ALTER TABLE access_grant
    DROP CONSTRAINT access_grant_desktop_of_rdp,
    DROP COLUMN desktop_height,
    DROP COLUMN desktop_width;
ALTER TABLE resource
    DROP CONSTRAINT resource_rdp_complete,
    DROP COLUMN rdp_mode,
    DROP COLUMN rdp_certificate_sha256,
    DROP COLUMN rdp_target_name,
    DROP COLUMN rdp_port;
