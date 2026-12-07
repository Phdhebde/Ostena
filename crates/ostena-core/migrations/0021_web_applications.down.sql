-- Back to the previous migration (ADR-0011, reversible migrations): the web
-- grants go, with the sessions opened for them; the web settings of the
-- resources are dropped, the resources stay; the web functions are taken
-- from the rights and the rules (a rule left without function by a
-- `deny_functions` goes).

DELETE FROM session_transcript WHERE session_id IN (
    SELECT s.id FROM access_session s JOIN access_grant g ON g.jti = s.jti
    WHERE g.protocol = 'web');
DELETE FROM access_session WHERE jti IN (SELECT jti FROM access_grant WHERE protocol = 'web');
DELETE FROM access_grant WHERE protocol = 'web';
UPDATE access_grant SET rights = rights & 1023 WHERE rights >= 1024;
ALTER TABLE access_grant
    DROP CONSTRAINT access_grant_web_token_of_web,
    DROP COLUMN web_token,
    DROP CONSTRAINT access_grant_rights_check,
    ADD CONSTRAINT access_grant_rights_check CHECK (rights >= 0 AND rights < 1024);

-- Only when there are some: the statement triggers would raise the version
-- of the policy even for no row.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_right
               WHERE functions && ARRAY['upload', 'download', 'write']::text[]) THEN
        UPDATE access_right
            SET functions = ARRAY(SELECT f FROM unnest(functions) f
                                  WHERE f NOT IN ('upload', 'download', 'write'))
            WHERE functions && ARRAY['upload', 'download', 'write']::text[];
    END IF;
    IF EXISTS (SELECT 1 FROM access_rule
               WHERE functions && ARRAY['upload', 'download', 'write']::text[]) THEN
        DELETE FROM access_rule
            WHERE effect = 'deny_functions'
              AND functions <@ ARRAY['upload', 'download', 'write']::text[];
        UPDATE access_rule
            SET functions = ARRAY(SELECT f FROM unnest(functions) f
                                  WHERE f NOT IN ('upload', 'download', 'write'))
            WHERE functions && ARRAY['upload', 'download', 'write']::text[];
    END IF;
END;
$$;
ALTER TABLE access_right
    DROP CONSTRAINT access_right_functions_check,
    ADD CONSTRAINT access_right_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding']::text[]
               AND cardinality(functions) <= 4);
ALTER TABLE access_rule
    DROP CONSTRAINT access_rule_functions_check,
    ADD CONSTRAINT access_rule_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding']::text[]
               AND cardinality(functions) <= 4);

ALTER TABLE resource
    DROP CONSTRAINT resource_web_complete,
    DROP COLUMN web_paths,
    DROP COLUMN web_tls12,
    DROP COLUMN web_mode,
    DROP COLUMN web_spki_sha256,
    DROP COLUMN web_origins;
