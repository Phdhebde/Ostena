-- Sessions under the eyes of a supervisor (ADR-0045, section 7): for
-- everything, a resource or a group of accounts, nothing typed reaches the
-- target while no supervisor watches the session. A setting apart from the
-- rules, like approval_requirement: the decision point never reads it.
CREATE TABLE supervision_requirement (
    id               uuid        PRIMARY KEY,
    -- Neither: every session.
    resource_id      uuid        UNIQUE REFERENCES resource (id),
    account_group_id uuid        UNIQUE REFERENCES account_group (id),
    set_by           text        NOT NULL CHECK (char_length(set_by) BETWEEN 1 AND 128),
    set_at           timestamptz NOT NULL DEFAULT now(),
    CHECK (resource_id IS NULL OR account_group_id IS NULL)
);

CREATE UNIQUE INDEX supervision_requirement_everything ON supervision_requirement ((true))
    WHERE resource_id IS NULL AND account_group_id IS NULL;

GRANT SELECT, INSERT, DELETE ON supervision_requirement TO ostena_app;

-- The bit of the grants that says so (ostena_grant::Rights::SUPERVISED).
ALTER TABLE access_grant
    DROP CONSTRAINT access_grant_rights_check,
    ADD CONSTRAINT access_grant_rights_check CHECK (rights >= 0 AND rights < 4096);
