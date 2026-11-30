-- Back to the previous migration (ADR-0011, reversible migrations): the
-- re-authentication flows in progress become plain login flows, which no
-- callback can complete for that session any more.

ALTER TABLE federated_flow DROP COLUMN login_session_id;
