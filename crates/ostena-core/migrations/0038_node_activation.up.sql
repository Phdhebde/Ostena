-- The active node (ADR-0041, section 4): which core holds this database,
-- and whether a pair may write without its standby.

-- One row, replaced at every activation of a core. `term` is the mandate
-- sent to the agents: the timeline of PostgreSQL in its high bits, then a
-- number of the sequence push_version, so that a node promoted later is
-- always above a former one, whatever that one wrote alone.
CREATE TABLE core_activation (
    id           boolean     PRIMARY KEY DEFAULT true CHECK (id),
    term         bigint      NOT NULL CHECK (term > 0),
    -- Name of the node in its pair; NULL for a single node.
    node         text        CHECK (octet_length(node) BETWEEN 1 AND 40),
    timeline     integer     NOT NULL CHECK (timeline > 0),
    activated_at timestamptz NOT NULL DEFAULT now(),
    -- The core wrote core.stopped with nothing left in its queue.
    stopped      boolean     NOT NULL DEFAULT false
);

-- « Seul »: declared by `ostena core pair init`, `solo`, `solo --end` and
-- `promote`, under the superuser of PostgreSQL. Replicated: a standby that
-- reads `solo` must not be promoted. No row on a single node.
CREATE TABLE pair_mode (
    id         boolean     PRIMARY KEY DEFAULT true CHECK (id),
    -- One more at every change; the mark left on the other node is one.
    generation bigint      NOT NULL CHECK (generation > 0),
    solo       boolean     NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);

-- The service (ADR-0011, roles): it never declares « seul » itself.
GRANT SELECT, INSERT, UPDATE ON core_activation TO ostena_app;
GRANT SELECT ON pair_mode TO ostena_app;
