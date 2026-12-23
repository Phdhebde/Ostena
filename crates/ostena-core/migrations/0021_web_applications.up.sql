-- Web applications of the isolated proxy (ADR-0030, PR 7).
--
-- A resource is a web application once `web_origins` is set: 1 to 16
-- origins `https://host[:port]` (lower case, parsed strictly by the core),
-- the first being the entry point. `web_spki_sha256` pins the
-- SubjectPublicKeyInfo of each origin, in the same order, or is NULL when
-- the agents validate by PKI. `web_mode` is `proxy` (mode 1) or `isolated`
-- (mode 3, v1: refused until it exists). `web_tls12` admits TLS 1.2 towards
-- this application (accepted deviation, logged by the agent at every
-- session). `web_paths` are the allowed path prefixes (none: every path).
-- The settings are written with the resource: the service role gets no new
-- privilege.
--
-- A browser grant of protocol `web` carries the token of its public origin
-- (`https://<token>.<apps domain>`, 26 base32 characters, 130 bits), drawn
-- by the core at issue and sent to the agent in `session_params`.
--
-- The functions of the rights and the rules gain `upload`, `download`
-- (one direction each, for the web applications) and `write` (methods that
-- change state; without it a web session is read-only); the rights bits of
-- a grant gain bit 10 (ADR-0004).

ALTER TABLE resource
    ADD COLUMN web_origins text[]
        CHECK (cardinality(web_origins) BETWEEN 1 AND 16
               AND array_to_string(web_origins, ' ') !~ '[[:cntrl:]]'
               AND array_to_string(web_origins, ' ') ~ '^https://'),
    ADD COLUMN web_spki_sha256 bytea[],
    ADD COLUMN web_mode text CHECK (web_mode IN ('proxy', 'isolated')),
    ADD COLUMN web_tls12 boolean NOT NULL DEFAULT false,
    ADD COLUMN web_paths text[] NOT NULL DEFAULT '{}'
        CHECK (cardinality(web_paths) <= 32),
    ADD CONSTRAINT resource_web_complete
        CHECK ((web_origins IS NULL) = (web_mode IS NULL)
               AND (web_origins IS NOT NULL
                    OR (web_spki_sha256 IS NULL AND NOT web_tls12
                        AND cardinality(web_paths) = 0))
               AND (web_spki_sha256 IS NULL
                    OR cardinality(web_spki_sha256) = cardinality(web_origins)));

ALTER TABLE access_grant
    ADD COLUMN web_token text CHECK (web_token ~ '^[a-z2-7]{26}$'),
    ADD CONSTRAINT access_grant_web_token_of_web
        CHECK ((web_token IS NULL) OR (protocol = 'web' AND channel = 'web')),
    DROP CONSTRAINT access_grant_rights_check,
    ADD CONSTRAINT access_grant_rights_check CHECK (rights >= 0 AND rights < 2048);

ALTER TABLE access_right
    DROP CONSTRAINT access_right_functions_check,
    ADD CONSTRAINT access_right_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding', 'upload', 'download', 'write']::text[]
               AND cardinality(functions) <= 7);

ALTER TABLE access_rule
    DROP CONSTRAINT access_rule_functions_check,
    ADD CONSTRAINT access_rule_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding', 'upload', 'download', 'write']::text[]
               AND cardinality(functions) <= 7);
