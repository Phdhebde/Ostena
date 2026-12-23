-- Back to the previous migration (ADR-0011, reversible migrations): the
-- service no longer deletes the access requests nor their rules. The
-- requests already purged stay gone.

DROP INDEX access_grant_rule;
DROP TRIGGER access_rule_deletion ON access_rule;
DROP FUNCTION access_rule_deletion();
REVOKE DELETE ON access_rule FROM ostena_app;
REVOKE DELETE ON access_request FROM ostena_app;
