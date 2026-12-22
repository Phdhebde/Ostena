-- Retention of the access requests (ADR-0033, section 4): the core purges
-- the requests ended for longer than `sessions_days`, with their reasons,
-- and the rule their approval created. The audit chain keeps the decision
-- (`access_request.*`, with the length and the keyed hash of the reasons).
--
-- A request stays while a grant names its rule: a session not purged yet,
-- or held for a litigation, keeps its grant.

GRANT DELETE ON access_request TO ostena_app;
GRANT DELETE ON access_rule TO ostena_app;

-- The service only deletes the rules of the approvals, once their range is
-- over: the rules written by an administrator are revoked, never deleted.
-- It cannot turn one into the other (no UPDATE on request_id nor
-- valid_until), and the search path is pinned so that a setting of its
-- session does not change what now() and the comparison mean.
CREATE FUNCTION access_rule_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF OLD.request_id IS NULL
       OR OLD.valid_until IS NULL
       OR OLD.valid_until > extract(epoch FROM now()) THEN
        RAISE EXCEPTION 'access_rule % : only the past rule of an approval is deleted', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER access_rule_deletion BEFORE DELETE ON access_rule
    FOR EACH ROW EXECUTE FUNCTION access_rule_deletion();

-- The grants of a rule, looked up by the purge.
CREATE INDEX access_grant_rule ON access_grant (rule_id) WHERE rule_id IS NOT NULL;
