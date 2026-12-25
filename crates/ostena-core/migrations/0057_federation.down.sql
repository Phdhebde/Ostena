-- Ostena is the provider of nobody any more: what it let in leaves the
-- history with it, and stays in the audit chain.
DELETE FROM retention_hold WHERE session_id IN (SELECT session_id FROM federation_session);
DELETE FROM access_session WHERE id IN (SELECT session_id FROM federation_session);
DROP TABLE federation_assertion;
DROP TABLE federation_code;
DROP TABLE federation_session;
DROP TABLE federation_request;
DROP TABLE federation_client;

DELETE FROM access_grant WHERE channel = 'federation';
ALTER TABLE access_session ALTER COLUMN agent_id SET NOT NULL;
ALTER TABLE access_grant
    DROP CONSTRAINT access_grant_federation,
    DROP CONSTRAINT access_grant_consumed,
    ADD CONSTRAINT access_grant_check1
        CHECK ((consumed_at IS NULL) = (consumed_by IS NULL)),
    DROP CONSTRAINT access_grant_channel_check,
    ADD CONSTRAINT access_grant_channel_check
        CHECK (channel IN ('cli', 'web', 'rdp-direct', 'rdp-file', 'vnc-native')),
    ALTER COLUMN agent_id SET NOT NULL;
