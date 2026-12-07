-- Back to the previous migration (ADR-0011, reversible migrations): the
-- requests go. The rules created by approvals stay, as written: an
-- allowing rule on one user and one account for a range, no wider in
-- schema 18 than it was.
REVOKE UPDATE (state, decided_by, decided_at, decision_reason, ended_at) ON access_request
    FROM ostena_app;
ALTER TABLE access_rule
    DROP CONSTRAINT access_rule_request_allows,
    DROP COLUMN request_id;
DROP TABLE access_request;
