-- Federated identity sources (ADR-0021, amendment of 2026-11-30): OIDC and
-- SAML 2.0 providers for the logins of the portal, WebAuthn as a second
-- factor.
--
-- A user of a provider is `source/identifier` like a user of a directory,
-- identified at the provider by `external_id` (`sub`, persistent NameID),
-- but has no DN.

ALTER TABLE app_user
    DROP CONSTRAINT app_user_directory_check,
    ADD CONSTRAINT app_user_directory_check CHECK (
        (source = 'local') = (external_id IS NULL)
        AND (source <> 'local' OR directory_dn IS NULL)
        AND (NOT directory_disabled OR (source <> 'local' AND state = 'disabled'))
    );

-- Logins in progress at a provider (OIDC authorization code flow, SAML
-- request) and WebAuthn challenges. The browser holds a random secret in a
-- cookie; only its SHA-256 is kept. A flow is consumed once.
CREATE TABLE federated_flow (
    id             uuid    PRIMARY KEY,
    source         text    NOT NULL CHECK (source ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    kind           text    NOT NULL CHECK (kind IN ('oidc', 'saml', 'webauthn-register',
                                                     'webauthn-login')),
    browser_sha256 bytea   NOT NULL CHECK (length(browser_sha256) = 32),
    -- The user of a WebAuthn ceremony.
    user_id        uuid    REFERENCES app_user (id),
    -- The WebAuthn challenge.
    challenge      bytea   CHECK (length(challenge) = 32),
    created_at     bigint  NOT NULL CHECK (created_at > 0),
    expires_at     bigint  NOT NULL CHECK (expires_at > created_at),
    consumed_at    bigint  CHECK (consumed_at >= created_at)
);

CREATE INDEX federated_flow_expiry ON federated_flow (expires_at);

-- Identifiers already accepted from a provider (`jti` of a logout token,
-- ID of a SAML assertion or message), until they expire: a second use is a
-- replay.
CREATE TABLE federated_replay (
    source     text   NOT NULL CHECK (source ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    id_sha256  bytea  NOT NULL CHECK (length(id_sha256) = 32),
    expires_at bigint NOT NULL CHECK (expires_at > 0),
    PRIMARY KEY (source, id_sha256)
);

CREATE INDEX federated_replay_expiry ON federated_replay (expires_at);

-- A browser session opened by a provider: the second factor may still be
-- due, and the session of the provider is kept for the propagated logout.
ALTER TABLE web_session
    ADD COLUMN second_factor_pending boolean NOT NULL DEFAULT false,
    ADD COLUMN identity_source text CHECK (identity_source ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    ADD COLUMN idp_subject text CHECK (octet_length(idp_subject) BETWEEN 1 AND 256
                                       AND idp_subject !~ '[[:cntrl:]]'),
    ADD COLUMN idp_session text CHECK (octet_length(idp_session) BETWEEN 1 AND 256
                                       AND idp_session !~ '[[:cntrl:]]'),
    ADD CONSTRAINT web_session_federated_check CHECK (
        (identity_source IS NULL) = (idp_subject IS NULL)
        AND (idp_session IS NULL OR identity_source IS NOT NULL)
        AND (NOT second_factor_pending OR identity_source IS NOT NULL)
    );

CREATE INDEX web_session_idp ON web_session (identity_source, idp_subject)
    WHERE identity_source IS NOT NULL;

-- WebAuthn authenticators, a second factor besides the TOTP.
CREATE TABLE webauthn_credential (
    id            uuid        PRIMARY KEY,
    user_id       uuid        NOT NULL REFERENCES app_user (id),
    credential_id bytea       NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 16 AND 1023),
    -- The COSE key of the authenticator.
    public_key    bytea       NOT NULL CHECK (length(public_key) BETWEEN 32 AND 2048),
    algorithm     integer     NOT NULL CHECK (algorithm IN (-7, -257)),
    sign_count    bigint      NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    name          text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64
                                              AND name !~ '[[:cntrl:]]'),
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz,
    disabled_at   timestamptz
);

CREATE INDEX webauthn_credential_user ON webauthn_credential (user_id);

-- The service (ADR-0011, roles): flows are created, consumed and purged;
-- replay identifiers are added and purged; authenticators are registered,
-- used and disabled, never deleted.
GRANT SELECT, INSERT, UPDATE, DELETE ON federated_flow TO ostena_app;
GRANT SELECT, INSERT, DELETE ON federated_replay TO ostena_app;
GRANT SELECT, INSERT, UPDATE ON webauthn_credential TO ostena_app;
