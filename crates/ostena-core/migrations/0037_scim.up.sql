-- Inbound SCIM 2.0 (ADR-0040, section 9): the clients, their tokens, and
-- what a provider says of the people and the groups of its source.
--
-- The accounts, the memberships and the login sessions stay in their own
-- tables, where the triggers of migration 35 write their history: these
-- tables only add what SCIM needs to find them again.

-- A client is bound to one identity source for good; a revoked client
-- never comes back, and its name is never given again (the audit chain
-- names it).
CREATE TABLE scim_client (
    id               uuid        PRIMARY KEY,
    name             text        NOT NULL UNIQUE
                                 CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    source           text        NOT NULL
                                 CHECK (source ~ '^[a-z0-9][a-z0-9-]{0,31}$'
                                        AND source <> 'local'),
    -- The networks it may call from (CIDR, normalised by the core); empty:
    -- any.
    addresses        text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(addresses) <= 16),
    created_at       timestamptz NOT NULL DEFAULT now(),
    created_by       text        NOT NULL CHECK (octet_length(created_by) BETWEEN 1 AND 128),
    revoked_at       timestamptz,
    revoked_by       text        CHECK (octet_length(revoked_by) BETWEEN 1 AND 128),
    -- A departure in number announced by an administrator: how many people
    -- more than the guard admits, and until when (Unix seconds).
    extra_departures integer     NOT NULL DEFAULT 0
                                 CHECK (extra_departures BETWEEN 0 AND 100000),
    extra_until      bigint      NOT NULL DEFAULT 0 CHECK (extra_until >= 0),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);

-- One client at a time decides for a source.
CREATE UNIQUE INDEX scim_client_source ON scim_client (source) WHERE revoked_at IS NULL;

-- SHA-256 of 256 random bits: nothing to guess, so no slow hash. The token
-- itself is shown once and kept nowhere.
CREATE TABLE scim_token (
    digest     bytea  PRIMARY KEY CHECK (length(digest) = 32),
    client_id  uuid   NOT NULL REFERENCES scim_client (id),
    issued_at  bigint NOT NULL CHECK (issued_at > 0),
    expires_at bigint NOT NULL,
    CHECK (expires_at > issued_at)
);

CREATE INDEX scim_token_client ON scim_token (client_id);

-- A person announced by SCIM. Their identifier in SCIM is that of their
-- account.
CREATE TABLE scim_user (
    user_id     uuid   PRIMARY KEY REFERENCES app_user (id),
    -- `userName`, whole: the account only keeps the part before `@`.
    user_name   text   NOT NULL CHECK (octet_length(user_name) BETWEEN 1 AND 256),
    -- Since when the provider says they are inactive, and since when it
    -- deleted them, Unix seconds.
    departed_at bigint CHECK (departed_at > 0),
    deleted_at  bigint CHECK (deleted_at > 0),
    CHECK (deleted_at IS NULL OR departed_at IS NOT NULL)
);

CREATE INDEX scim_user_name ON scim_user (lower(user_name));
CREATE INDEX scim_user_departed ON scim_user (departed_at) WHERE departed_at IS NOT NULL;

-- A group announced by SCIM, and the group of the core its members go to.
CREATE TABLE scim_group (
    id            uuid        PRIMARY KEY,
    source        text        NOT NULL
                              CHECK (source ~ '^[a-z0-9][a-z0-9-]{0,31}$' AND source <> 'local'),
    user_group_id uuid        NOT NULL REFERENCES user_group (id),
    external_id   text        CHECK (octet_length(external_id) BETWEEN 1 AND 128),
    display_name  text        NOT NULL CHECK (octet_length(display_name) BETWEEN 1 AND 256),
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source, user_group_id),
    UNIQUE (source, external_id)
);

CREATE UNIQUE INDEX scim_group_name ON scim_group (source, lower(display_name));

-- Whether a provider still presents this account as active through SCIM: it
-- is then not erased, SCIM would create it again.
CREATE FUNCTION scim_presents(uuid) RETURNS boolean LANGUAGE sql STABLE
    SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.scim_user s
          JOIN public.app_user u ON u.id = s.user_id
          JOIN public.scim_client c ON c.source = u.source AND c.revoked_at IS NULL
         WHERE s.user_id = $1 AND s.departed_at IS NULL)
$$;

-- The database holds the essential on its side: the service can neither
-- bring a local account under SCIM, nor revive a revoked client, nor move
-- one to another source (no privilege on the column).
CREATE FUNCTION scim_user_federated() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.app_user u
                    WHERE u.id = NEW.user_id AND u.source <> 'local') THEN
        RAISE EXCEPTION 'scim_user % : a local account is never provisioned', NEW.user_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER scim_user_federated BEFORE INSERT ON scim_user
    FOR EACH ROW EXECUTE FUNCTION scim_user_federated();

CREATE FUNCTION scim_client_revoked() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'scim_client % : a revoked client does not change', OLD.id
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER scim_client_revoked BEFORE UPDATE ON scim_client
    FOR EACH ROW WHEN (OLD.revoked_at IS NOT NULL)
    EXECUTE FUNCTION scim_client_revoked();

-- The service (ADR-0011, roles).
GRANT SELECT, INSERT ON scim_client TO ostena_app;
GRANT UPDATE (revoked_at, revoked_by, extra_departures, extra_until) ON scim_client TO ostena_app;
GRANT SELECT, INSERT, DELETE ON scim_token TO ostena_app;
GRANT UPDATE (expires_at) ON scim_token TO ostena_app;
GRANT SELECT, INSERT, DELETE ON scim_user TO ostena_app;
GRANT UPDATE (user_name, departed_at, deleted_at) ON scim_user TO ostena_app;
GRANT SELECT, INSERT, DELETE ON scim_group TO ostena_app;
GRANT UPDATE (external_id, display_name) ON scim_group TO ostena_app;
