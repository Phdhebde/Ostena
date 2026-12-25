-- Live supervision (ADR-0045): a role that sees the sessions in progress of
-- every user, writes to their user and cuts them.
ALTER TABLE user_role DROP CONSTRAINT user_role_role_check;
ALTER TABLE user_role
    ADD CONSTRAINT user_role_role_check
        CHECK (role IN ('admin', 'policy', 'audit', 'supervisor'));

-- When a supervisor cut the session, Unix seconds (clock of the core). The
-- order is repeated to the agent until it reports the end, and the session
-- cannot be resumed. Who and why: in the audit chain only
-- (`access.session_cut`).
--
-- The service already holds SELECT, INSERT and UPDATE on access_session
-- (migration 6), which cover the new column.
ALTER TABLE access_session ADD COLUMN cut_at bigint;
