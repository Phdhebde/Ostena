-- The SAML applications leave the history with their sessions; both stay in
-- the audit chain.
REVOKE UPDATE (request_key) ON federation_client FROM ostena_app;
DROP TABLE federation_certificate;
DROP TABLE federation_response;
DELETE FROM federation_request WHERE saml_id IS NOT NULL;
ALTER TABLE federation_request DROP COLUMN saml_unspecified, DROP COLUMN saml_id;
DELETE FROM retention_hold WHERE session_id IN
    (SELECT s.session_id FROM federation_session s
     JOIN federation_client c ON c.id = s.client_id WHERE c.protocol = 'saml');
DELETE FROM access_session WHERE id IN
    (SELECT s.session_id FROM federation_session s
     JOIN federation_client c ON c.id = s.client_id WHERE c.protocol = 'saml');
DELETE FROM federation_client WHERE protocol = 'saml';
ALTER TABLE federation_client
    DROP CONSTRAINT federation_client_proof,
    ADD CONSTRAINT federation_client_proof CHECK ((secret_sha256 IS NULL) <> (key_p256 IS NULL)),
    DROP COLUMN request_key,
    DROP COLUMN entity_id,
    DROP COLUMN protocol;
