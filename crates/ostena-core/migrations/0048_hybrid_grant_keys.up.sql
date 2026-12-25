-- The keys that sign the grants in double signature, ECDSA P-256 and
-- ML-DSA-65 (ADR-0004, format v3), next to the P-256 keys of `grant_key`,
-- which sign the grants of the password fields.
CREATE TABLE grant_hybrid_key (
    kid          bytea  PRIMARY KEY CHECK (octet_length(kid) = 8),
    -- ostena_crypto::hybrid::signature::PUBLIC_KEY_LEN.
    public       bytea  NOT NULL UNIQUE CHECK (octet_length(public) = 2025),
    activated_at bigint NOT NULL,
    -- Set when another key becomes active, or when the core is configured
    -- without any: kept until the grants it signed have expired.
    retire_at    bigint
);

GRANT SELECT, INSERT, UPDATE ON grant_hybrid_key TO ostena_app;
