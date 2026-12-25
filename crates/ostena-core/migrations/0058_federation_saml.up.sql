-- Applications that trust Ostena by SAML 2.0 (ADR-0047, section 4), beside
-- those of OpenID Connect.
ALTER TABLE federation_client
    ADD COLUMN protocol    text NOT NULL DEFAULT 'oidc' CHECK (protocol IN ('oidc', 'saml')),
    -- What a SAML application calls itself (entityID).
    ADD COLUMN entity_id   text CHECK (octet_length(entity_id) BETWEEN 1 AND 1024
                                       AND entity_id !~ '[[:space:][:cntrl:]]'),
    -- The key or certificate (PEM) that signs its requests, required then.
    ADD COLUMN request_key text CHECK (octet_length(request_key) <= 16384),
    DROP CONSTRAINT federation_client_proof,
    ADD CONSTRAINT federation_client_proof CHECK (
        CASE protocol
            WHEN 'oidc' THEN (secret_sha256 IS NULL) <> (key_p256 IS NULL)
                             AND entity_id IS NULL AND request_key IS NULL
            -- One address of return, and no way to be told of an end.
            ELSE secret_sha256 IS NULL AND key_p256 IS NULL AND entity_id IS NOT NULL
                 AND cardinality(redirect_uris) = 1 AND logout_url IS NULL
        END);
CREATE UNIQUE INDEX federation_client_entity ON federation_client (entity_id)
    WHERE removed_at IS NULL;

-- A SAML request: the ID its answer names, and whether that answer must say
-- « unspecified » for the authentication. Its RelayState is in state.
ALTER TABLE federation_request
    ADD COLUMN saml_id          text,
    ADD COLUMN saml_unspecified boolean NOT NULL DEFAULT false;

-- An answer decided, that the browser of the person fetches once to post it
-- to the application. Without session: the person went back.
CREATE TABLE federation_response (
    id               uuid    PRIMARY KEY,
    client_id        uuid    NOT NULL REFERENCES federation_client (id),
    login_session_id uuid    NOT NULL REFERENCES login_session (id) ON DELETE CASCADE,
    session_id       uuid    REFERENCES federation_session (session_id) ON DELETE CASCADE,
    saml_id          text    NOT NULL,
    relay_state      text,
    unspecified      boolean NOT NULL,
    auth_time        bigint  NOT NULL,
    expires_at       bigint  NOT NULL
);
CREATE INDEX federation_response_session ON federation_response (session_id);
CREATE INDEX federation_response_login ON federation_response (login_session_id);
CREATE INDEX federation_response_expiry ON federation_response (expires_at);

-- The certificate that the SAML applications keep for each signing key: made
-- once, the same on both nodes of a pair.
CREATE TABLE federation_certificate (
    kid         text        PRIMARY KEY,
    certificate bytea       NOT NULL CHECK (length(certificate) <= 8192),
    created_at  timestamptz NOT NULL DEFAULT now()
);

GRANT UPDATE (request_key) ON federation_client TO ostena_app;
GRANT SELECT, INSERT, DELETE ON federation_response TO ostena_app;
GRANT SELECT, INSERT ON federation_certificate TO ostena_app;
