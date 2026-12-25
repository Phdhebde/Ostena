-- Ostena as the identity provider of web applications (ADR-0047): an
-- assertion only comes out of a grant, which the core consumes itself.

-- An application that trusts Ostena. Its identifier is its client_id.
CREATE TABLE federation_client (
    id            uuid    PRIMARY KEY,
    resource_id   uuid    NOT NULL REFERENCES resource (id),
    -- Where the portal sends the person, who comes back with a request.
    start_url     text    NOT NULL CHECK (start_url ~ '^https://' AND octet_length(start_url) <= 1024
                                          AND start_url !~ '[[:space:][:cntrl:]]'),
    -- Compared whole: no pattern.
    redirect_uris text[]  NOT NULL CHECK (cardinality(redirect_uris) BETWEEN 1 AND 8),
    -- SHA-256 of a secret of 256 random bits, or the key that signs its
    -- private_key_jwt (uncompressed SEC1 point).
    secret_sha256 bytea   CHECK (length(secret_sha256) = 32),
    key_p256      bytea   CHECK (length(key_p256) = 65),
    pkce_required boolean NOT NULL DEFAULT true,
    -- Signed in RSA: an accepted deviation (ADR-0009).
    rsa           boolean NOT NULL DEFAULT false,
    -- Told of the end of a session (Back-Channel Logout).
    logout_url    text    CHECK (logout_url ~ '^https://' AND octet_length(logout_url) <= 1024
                                 AND logout_url !~ '[[:space:][:cntrl:]]'),
    -- « claim=value », the value with {account}, {user.name} or
    -- {user.display_name}.
    attributes    text[]  NOT NULL DEFAULT '{}' CHECK (cardinality(attributes) <= 16),
    created_at    timestamptz NOT NULL DEFAULT now(),
    created_by    text    NOT NULL,
    removed_at    timestamptz,
    CONSTRAINT federation_client_proof CHECK ((secret_sha256 IS NULL) <> (key_p256 IS NULL))
);
CREATE UNIQUE INDEX federation_client_resource ON federation_client (resource_id)
    WHERE removed_at IS NULL;

-- A request of an application, kept while the person signs in; deleted by
-- its answer.
CREATE TABLE federation_request (
    id           uuid   PRIMARY KEY,
    client_id    uuid   NOT NULL REFERENCES federation_client (id),
    redirect_uri text   NOT NULL,
    state        text,
    nonce        text,
    challenge    text,
    max_age      bigint CHECK (max_age >= 0),
    created_at   bigint NOT NULL,
    expires_at   bigint NOT NULL
);
CREATE INDEX federation_request_expiry ON federation_request (expires_at);

-- The grant and the session of an assertion have no agent.
ALTER TABLE access_grant
    ALTER COLUMN agent_id DROP NOT NULL,
    DROP CONSTRAINT access_grant_channel_check,
    ADD CONSTRAINT access_grant_channel_check
        CHECK (channel IN ('cli', 'web', 'rdp-direct', 'rdp-file', 'vnc-native', 'federation')),
    DROP CONSTRAINT access_grant_check1,
    ADD CONSTRAINT access_grant_consumed
        CHECK ((consumed_at IS NULL) = (consumed_by IS NULL) OR channel = 'federation'),
    ADD CONSTRAINT access_grant_federation
        CHECK ((channel = 'federation') = (agent_id IS NULL)
               AND (channel <> 'federation' OR (protocol = 'web' AND consumed_at IS NOT NULL
                                                AND consumed_by IS NULL)));
ALTER TABLE access_session ALTER COLUMN agent_id DROP NOT NULL;

CREATE TABLE federation_session (
    session_id      uuid    PRIMARY KEY REFERENCES access_session (id) ON DELETE CASCADE,
    client_id       uuid    NOT NULL REFERENCES federation_client (id),
    -- What the application knows the session by: kept by the assertions
    -- renewed for the same login session and account.
    sid             uuid    NOT NULL,
    -- The logout to send: when, how many times it failed. NULL: none.
    logout_at       bigint,
    logout_attempts integer NOT NULL DEFAULT 0
);
CREATE INDEX federation_session_sid ON federation_session (sid);
CREATE INDEX federation_session_logout ON federation_session (logout_at)
    WHERE logout_at IS NOT NULL;

-- An authorization code (60 s, once), then the access token it gave.
CREATE TABLE federation_code (
    code_sha256      bytea  PRIMARY KEY CHECK (length(code_sha256) = 32),
    session_id       uuid   NOT NULL REFERENCES federation_session (session_id) ON DELETE CASCADE,
    redirect_uri     text   NOT NULL,
    challenge        text,
    nonce            text,
    auth_time        bigint NOT NULL,
    expires_at       bigint NOT NULL,
    used_at          bigint,
    token_sha256     bytea  UNIQUE CHECK (length(token_sha256) = 32),
    token_expires_at bigint,
    CONSTRAINT federation_code_token
        CHECK ((token_sha256 IS NULL) = (token_expires_at IS NULL)
               AND (token_sha256 IS NULL OR used_at IS NOT NULL))
);
CREATE INDEX federation_code_session ON federation_code (session_id);
CREATE INDEX federation_code_expiry ON federation_code (expires_at);

-- The private_key_jwt already seen, until they expire.
CREATE TABLE federation_assertion (
    client_id  uuid   NOT NULL REFERENCES federation_client (id),
    jti        text   NOT NULL,
    expires_at bigint NOT NULL,
    PRIMARY KEY (client_id, jti)
);
CREATE INDEX federation_assertion_expiry ON federation_assertion (expires_at);

-- The service (ADR-0011, roles). The applications are declared by the
-- administrator of the machine, who runs the command as the service.
GRANT SELECT, INSERT ON federation_client TO ostena_app;
GRANT UPDATE (removed_at, secret_sha256, key_p256) ON federation_client TO ostena_app;
GRANT SELECT, INSERT, DELETE ON federation_request, federation_assertion TO ostena_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON federation_session, federation_code TO ostena_app;
