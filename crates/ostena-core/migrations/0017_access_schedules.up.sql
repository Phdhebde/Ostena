-- Recurring access windows (ADR-0031, PR 4a): schedules named by the
-- allowing rules, and the time zone of the resources.
--
-- A schedule is days of the week x ranges of local time, in an IANA time
-- zone (checked by the core against its embedded database before it is
-- written). With `target_zone`, the zone of the resource of the account,
-- when it has one, replaces it. Schedules are created, never changed nor
-- deleted: a rule under a new window is a new rule, as for the rights.

CREATE TABLE access_schedule (
    id          uuid        PRIMARY KEY,
    name        text        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    time_zone   text        NOT NULL CHECK (time_zone ~ '^[A-Za-z0-9_+/-]{1,64}$'),
    target_zone boolean     NOT NULL DEFAULT false,
    created_by  text        NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 128),
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- One range: days (bit 0 Monday to bit 6 Sunday), from `start_minute` to
-- `end_minute` after local midnight; an end not after the start crosses
-- midnight, 0 to 1440 is the whole day.
CREATE TABLE access_schedule_slot (
    schedule_id  uuid     NOT NULL REFERENCES access_schedule (id),
    position     smallint NOT NULL CHECK (position BETWEEN 0 AND 63),
    days         smallint NOT NULL CHECK (days BETWEEN 1 AND 127),
    start_minute smallint NOT NULL CHECK (start_minute BETWEEN 0 AND 1439),
    end_minute   smallint NOT NULL CHECK (end_minute BETWEEN 1 AND 1440),
    CHECK (start_minute <> end_minute),
    PRIMARY KEY (schedule_id, position)
);

-- An allowing rule may name a schedule; a refusal never does.
ALTER TABLE access_rule
    ADD COLUMN schedule_id uuid REFERENCES access_schedule (id),
    ADD CONSTRAINT access_rule_schedule_of_allow
        CHECK (schedule_id IS NULL OR effect = 'allow');

-- The time zone of a resource, for the schedules that follow the target.
ALTER TABLE resource
    ADD COLUMN time_zone text CHECK (time_zone ~ '^[A-Za-z0-9_+/-]{1,64}$');

-- A change of the zone of a resource changes the decisions: it raises the
-- version of the policy (migration 11). A schedule changes nothing until a
-- rule names it, and the rule raises the version.
CREATE TRIGGER resource_time_zone_policy AFTER UPDATE OF time_zone ON resource
    FOR EACH STATEMENT EXECUTE FUNCTION policy_changed();

-- The service (ADR-0011, roles): schedules and their ranges are created,
-- never changed nor deleted; the zone of a resource is set and cleared.
GRANT SELECT, INSERT ON access_schedule, access_schedule_slot TO ostena_app;
GRANT UPDATE (time_zone) ON resource TO ostena_app;
