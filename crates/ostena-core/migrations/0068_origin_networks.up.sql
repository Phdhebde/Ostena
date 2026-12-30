-- Networks of origin (ADR-0064): an allowing rule may be used from some
-- networks only.
--
-- A network is a name and 1 to 32 prefixes. As a window (migration 17), it
-- is created, never changed nor deleted: a rule bound to another network is
-- a new rule, so the history of the rights stays true.

CREATE TABLE source_network (
    id         uuid        PRIMARY KEY,
    name       text        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    prefixes   cidr[]      NOT NULL
        CHECK (cardinality(prefixes) BETWEEN 1 AND 32 AND array_position(prefixes, NULL) IS NULL),
    created_by text        NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- An allowing rule may name a network; a refusal never does. A network
-- changes nothing until a rule names it, and the rule raises the version of
-- the policy.
ALTER TABLE access_rule
    ADD COLUMN network_id uuid REFERENCES source_network (id),
    ADD CONSTRAINT access_rule_network_of_allow
        CHECK (network_id IS NULL OR effect = 'allow');

-- Where the access was asked from: an open session is decided again from
-- there after each change of the policy. Personal data: gone as soon as the
-- session is closed, or by the hourly purge when none was opened.
ALTER TABLE access_grant ADD COLUMN client_addr inet;
-- Few at a time: those of the open sessions and of the last hour.
CREATE INDEX access_grant_client_addr ON access_grant (expires_at)
    WHERE client_addr IS NOT NULL;

CREATE FUNCTION forget_client_addr() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE public.access_grant SET client_addr = NULL
     WHERE jti = NEW.jti AND client_addr IS NOT NULL;
    RETURN NULL;
END $$;
CREATE TRIGGER access_session_forget_client_addr AFTER UPDATE OF closed_at ON access_session
    FOR EACH ROW WHEN (OLD.closed_at IS NULL AND NEW.closed_at IS NOT NULL)
    EXECUTE FUNCTION forget_client_addr();

-- The list of the portal says it; the function that filters the view reads
-- its columns when it runs.
CREATE OR REPLACE VIEW listed_right AS
    WITH held AS (
        SELECT r.id, r.user_id, r.user_group_id, r.account_id, r.account_group_id, r.protocols,
               r.effect, r.functions, r.schedule_id, r.on_request, r.valid_until,
               r.max_session_secs, r.network_id
          FROM access_rule r
         WHERE r.revoked_at IS NULL AND r.request_id IS NULL AND r.emergency_id IS NULL
        UNION ALL
        SELECT d.id, d.user_id, NULL, d.account_id, NULL, ARRAY[d.protocol], 'allow',
               d.functions, NULL, false, d.valid_until, d.max_session_secs, NULL
          FROM access_right d
         WHERE d.revoked_at IS NULL)
    SELECT h.id, h.user_id, h.user_group_id, h.account_id, h.account_group_id, h.protocols,
           h.effect, h.functions, s.name AS schedule, h.on_request, h.valid_until,
           h.max_session_secs,
           COALESCE(u.name, ug.name) AS subject,
           COALESCE(u.display_name, ug.display_name, ug.name) AS subject_name,
           COALESCE(t.name, ag.name) AS target,
           t.display_name AS target_name,
           a.name AS account,
           g.id AS gateway_id,
           g.name AS gateway,
           n.name AS network
      FROM held h
      LEFT JOIN app_user u ON u.id = h.user_id
      LEFT JOIN user_group ug ON ug.id = h.user_group_id
      LEFT JOIN target_account a ON a.id = h.account_id
      LEFT JOIN resource t ON t.id = a.resource_id
      LEFT JOIN gateway_group g ON g.id = t.gateway_group
      LEFT JOIN account_group ag ON ag.id = h.account_group_id
      LEFT JOIN access_schedule s ON s.id = h.schedule_id
      LEFT JOIN source_network n ON n.id = h.network_id
     WHERE u.erased_at IS NULL;

-- The service (ADR-0011, roles).
GRANT SELECT, INSERT ON source_network TO ostena_app;
