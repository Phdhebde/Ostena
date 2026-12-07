-- Back to the previous migration (ADR-0011, reversible migrations): the
-- deadlines set by the core are dropped. The agents keep those they
-- received until the sessions end.

DROP INDEX access_session_open;
ALTER TABLE access_session
    DROP CONSTRAINT access_session_deadline_set,
    DROP CONSTRAINT access_session_deadline_code,
    DROP COLUMN deadline_refused,
    DROP COLUMN deadline_code,
    DROP COLUMN deadline_at;
