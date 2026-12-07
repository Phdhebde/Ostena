-- Deadline of the open sessions (ADR-0031, section 6).
--
-- `deadline_at` is the end of a session as the core last set it, Unix
-- seconds (clock of the core): its maximum length at the opening, then
-- brought forward, never pushed back, when a policy installed later refuses
-- it or shortens it. `deadline_code` is set once the core brought it
-- forward (`session_deadline` repeated to the agent every 5 s until the end
-- is reported); `deadline_refused`, when the access is refused: the agent
-- then ends the session after its warning. Sessions opened before this
-- migration have no deadline: the core sets one at its next decision.
--
-- The service already holds SELECT, INSERT and UPDATE on access_session
-- (migration 6), which cover the new columns.

ALTER TABLE access_session
    ADD COLUMN deadline_at bigint,
    ADD COLUMN deadline_code text CHECK (deadline_code IN ('POL-E001', 'POL-E002', 'POL-E003', 'POL-E007')),
    ADD COLUMN deadline_refused boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT access_session_deadline_code
        CHECK (deadline_code IS NOT NULL OR NOT deadline_refused),
    ADD CONSTRAINT access_session_deadline_set
        CHECK (deadline_code IS NULL OR deadline_at IS NOT NULL);

-- The open sessions, read after every installation of the policy, and the
-- deadlines to repeat.
CREATE INDEX access_session_open ON access_session (agent_id) WHERE closed_at IS NULL;
