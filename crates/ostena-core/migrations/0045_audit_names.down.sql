-- Back to a chain that holds the names (ADR-0012). The openings of the
-- references already written are kept aside, out of reach of the service:
-- the chain is never rewritten, and a new migration 45 takes them back.
-- To destroy them instead: DROP SCHEMA ostena_reverted CASCADE.

DROP TRIGGER audit_name_deletion ON audit_name;
DROP FUNCTION audit_name_deletion();
REVOKE ALL ON audit_name FROM ostena_app;

CREATE SCHEMA ostena_reverted;
ALTER TABLE audit_name SET SCHEMA ostena_reverted;
