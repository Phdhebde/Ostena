-- Device authorizations of `ostena login --device` (RFC 8628, ADR-0021,
-- amendment of 2026-11-30).
--
-- The workstation holds the device code; the core keeps only its SHA-256.
-- The user code (8 letters) is confirmed in the portal by a signed-in user,
-- who becomes the owner (`user_id`); the next poll consumes the row and
-- opens the login session for the public key given at the start. Rows past
-- their expiry are deleted by the next authorization request.

CREATE TABLE device_authorization (
    id                 uuid        PRIMARY KEY,
    device_code_sha256 bytea       NOT NULL UNIQUE CHECK (length(device_code_sha256) = 32),
    user_code          text        NOT NULL UNIQUE
                                   CHECK (user_code ~ '^[BCDFGHJKLMNPQRSTVWXZ]{8}$'),
    -- SEC1 uncompressed P-256 point.
    p256_public        bytea       NOT NULL CHECK (length(p256_public) = 65),
    ttl_secs           bigint      CHECK (ttl_secs BETWEEN 60 AND 28800),
    client_addr        text        NOT NULL CHECK (octet_length(client_addr) BETWEEN 1 AND 64),
    requested_at       bigint      NOT NULL CHECK (requested_at > 0),
    expires_at         bigint      NOT NULL CHECK (expires_at > requested_at),
    -- Least time of the next poll (`slow_down` before it).
    next_poll_at       bigint      NOT NULL,
    state              text        NOT NULL DEFAULT 'pending'
                                   CHECK (state IN ('pending', 'approved', 'denied', 'consumed')),
    user_id            uuid        REFERENCES app_user (id),
    decided_at         bigint,
    CHECK ((state = 'pending') = (user_id IS NULL)),
    CHECK ((state = 'pending') = (decided_at IS NULL))
);

CREATE INDEX device_authorization_expiry ON device_authorization (expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON device_authorization TO ostena_app;
