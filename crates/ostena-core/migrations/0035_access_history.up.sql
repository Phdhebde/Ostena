-- History of the rights (ADR-0040): who had access to what at a past
-- instant.
--
-- Rights and rules are created then revoked, windows and groups never
-- change: their rows already tell the past. What was overwritten or
-- deleted (memberships, administration roles, disablings lifted, time
-- zones of the resources, approval requirements) leaves here, when it ends,
-- one row with its period [started_at, ended_at). What still holds stays in
-- its own table only: nothing is copied, and a state never changed costs
-- nothing.
--
-- The rows are written by triggers under the owner of the schema: the
-- service reads them, and can neither write, change nor delete one.
CREATE TABLE access_history (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- user_group_member     subject: user, object: group, value: source
    -- account_group_member  subject: account, object: group
    -- user_role             subject: user, value: role
    -- user_disabled, resource_disabled, account_disabled: a disabling lifted
    -- resource_time_zone    subject: resource, value: zone (NULL: none)
    -- approval_requirement  subject: resource, object: group of accounts
    --                       (neither: everything), value: approvals:ticket
    kind       text        NOT NULL
                           CHECK (kind IN ('user_group_member', 'account_group_member',
                                           'user_role', 'user_disabled', 'resource_disabled',
                                           'account_disabled', 'resource_time_zone',
                                           'approval_requirement')),
    -- No foreign key: the history does not keep what it names.
    subject    uuid,
    object     uuid,
    value      text,
    started_at timestamptz NOT NULL,
    ended_at   timestamptz NOT NULL,
    CHECK (ended_at >= started_at),
    CHECK (subject IS NOT NULL OR kind = 'approval_requirement')
);

CREATE INDEX access_history_ended ON access_history (ended_at);
CREATE INDEX access_history_subject ON access_history (kind, subject);

-- Since when the history is complete: this migration, then the limit of
-- the last purge (`core.retention.sessions_days`). Before it, the core
-- answers that it does not know. `last_erasure`: the last time an account
-- was erased, with its history; an answer about an earlier instant says
-- that people may be missing.
CREATE TABLE access_history_start (
    id           boolean     PRIMARY KEY DEFAULT true CHECK (id),
    known_since  timestamptz NOT NULL,
    last_erasure timestamptz
);

INSERT INTO access_history_start (known_since) VALUES (now());

-- What ends, by table. The period never starts after its end, even when a
-- transaction started before the one that opened it closes it.
CREATE FUNCTION access_history_record() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    kind text;
    subject uuid;
    object uuid;
    value text;
    since timestamptz;
BEGIN
    CASE TG_TABLE_NAME
    WHEN 'user_group_member' THEN
        kind := 'user_group_member'; subject := OLD.user_id; object := OLD.group_id;
        value := OLD.source; since := OLD.added_at;
    WHEN 'account_group_member' THEN
        kind := 'account_group_member'; subject := OLD.account_id; object := OLD.group_id;
        since := OLD.added_at;
    WHEN 'user_role' THEN
        kind := 'user_role'; subject := OLD.user_id; value := OLD.role; since := OLD.granted_at;
    WHEN 'app_user' THEN
        kind := 'user_disabled'; subject := OLD.id; since := OLD.disabled_at;
    WHEN 'target_account' THEN
        kind := 'account_disabled'; subject := OLD.id; since := OLD.disabled_at;
    WHEN 'approval_requirement' THEN
        kind := 'approval_requirement'; subject := OLD.resource_id;
        object := OLD.account_group_id;
        value := OLD.approvals::text || ':' || OLD.ticket_required::text;
        since := OLD.set_at;
    WHEN 'resource' THEN
        subject := OLD.id;
        IF TG_ARGV[0] = 'zone' THEN
            kind := 'resource_time_zone'; value := OLD.time_zone;
            SELECT max(h.ended_at) INTO since FROM public.access_history h
             WHERE h.kind = 'resource_time_zone' AND h.subject = OLD.id;
            since := COALESCE(since, OLD.created_at);
        ELSE
            kind := 'resource_disabled'; since := OLD.disabled_at;
        END IF;
    END CASE;
    -- The memberships and roles of an erased account leave no trace.
    IF kind IN ('user_group_member', 'user_role')
       AND EXISTS (SELECT 1 FROM public.app_user u
                    WHERE u.id = subject AND u.erased_at IS NOT NULL) THEN
        RETURN NULL;
    END IF;
    INSERT INTO public.access_history (kind, subject, object, value, started_at, ended_at)
    VALUES (kind, subject, object, value, LEAST(since, now()), now());
    RETURN NULL;
END;
$$;

CREATE TRIGGER user_group_member_history AFTER DELETE ON user_group_member
    FOR EACH ROW EXECUTE FUNCTION access_history_record();
CREATE TRIGGER account_group_member_history AFTER DELETE ON account_group_member
    FOR EACH ROW EXECUTE FUNCTION access_history_record();
CREATE TRIGGER user_role_history AFTER DELETE ON user_role
    FOR EACH ROW EXECUTE FUNCTION access_history_record();
CREATE TRIGGER approval_requirement_history AFTER UPDATE OR DELETE ON approval_requirement
    FOR EACH ROW EXECUTE FUNCTION access_history_record();
CREATE TRIGGER app_user_history AFTER UPDATE ON app_user
    FOR EACH ROW WHEN (OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS NULL)
    EXECUTE FUNCTION access_history_record();
CREATE TRIGGER target_account_history AFTER UPDATE OF disabled_at ON target_account
    FOR EACH ROW WHEN (OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS NULL)
    EXECUTE FUNCTION access_history_record();
CREATE TRIGGER resource_history AFTER UPDATE OF disabled_at ON resource
    FOR EACH ROW WHEN (OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS NULL)
    EXECUTE FUNCTION access_history_record('disabled');
CREATE TRIGGER resource_zone_history AFTER UPDATE OF time_zone ON resource
    FOR EACH ROW WHEN (OLD.time_zone IS DISTINCT FROM NEW.time_zone)
    EXECUTE FUNCTION access_history_record('zone');

-- The erasure of an account takes its history away (ADR-0033, section 7).
CREATE FUNCTION access_history_erasure() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM public.access_history
     WHERE kind IN ('user_group_member', 'user_role', 'user_disabled') AND subject = NEW.id;
    UPDATE public.access_history_start SET last_erasure = GREATEST(last_erasure, now());
    RETURN NULL;
END;
$$;

CREATE TRIGGER app_user_history_erasure AFTER UPDATE ON app_user
    FOR EACH ROW WHEN (OLD.erased_at IS NULL AND NEW.erased_at IS NOT NULL)
    EXECUTE FUNCTION access_history_erasure();

-- The purge: the service raises the start, at most up to one day ago (the
-- shortest `sessions_days`) and never back; what ended before it goes with
-- it. An answer about a purged instant is "unknown", never "nobody".
CREATE FUNCTION access_history_raise() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.known_since < OLD.known_since OR NEW.known_since > now() - interval '1 day' THEN
        RAISE EXCEPTION 'access_history_start : only raised, up to one day ago'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION access_history_purge() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM public.access_history WHERE ended_at <= NEW.known_since;
    RETURN NULL;
END;
$$;

CREATE TRIGGER access_history_start_raise BEFORE UPDATE OF known_since ON access_history_start
    FOR EACH ROW EXECUTE FUNCTION access_history_raise();
CREATE TRIGGER access_history_start_purge AFTER UPDATE OF known_since ON access_history_start
    FOR EACH ROW EXECUTE FUNCTION access_history_purge();

-- The rows still in place are part of the history: the service does not
-- choose their dates. The functions below only bind it, not the owner.
--
-- A row starts when it is written (the column is the argument).
CREATE FUNCTION access_history_stamp() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_user = 'ostena_app' THEN
        NEW := jsonb_populate_record(NEW, jsonb_build_object(TG_ARGV[0], now()));
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER user_group_member_stamp BEFORE INSERT ON user_group_member
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('added_at');
CREATE TRIGGER account_group_member_stamp BEFORE INSERT ON account_group_member
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('added_at');
CREATE TRIGGER user_role_stamp BEFORE INSERT ON user_role
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('granted_at');
CREATE TRIGGER approval_requirement_stamp BEFORE INSERT OR UPDATE ON approval_requirement
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('set_at');
CREATE TRIGGER app_user_stamp BEFORE INSERT ON app_user
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('created_at');
CREATE TRIGGER resource_stamp BEFORE INSERT ON resource
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('created_at');
CREATE TRIGGER target_account_stamp BEFORE INSERT ON target_account
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('created_at');
CREATE TRIGGER access_right_stamp BEFORE INSERT ON access_right
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('created_at');
CREATE TRIGGER access_rule_stamp BEFORE INSERT ON access_rule
    FOR EACH ROW EXECUTE FUNCTION access_history_stamp('created_at');

-- A disabling starts now, and its date does not move.
CREATE FUNCTION access_history_disabling() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_user = 'ostena_app' AND NEW.disabled_at IS NOT NULL THEN
        NEW.disabled_at := COALESCE(OLD.disabled_at, now());
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER app_user_disabling BEFORE UPDATE ON app_user
    FOR EACH ROW WHEN (OLD.disabled_at IS DISTINCT FROM NEW.disabled_at
                       AND NEW.erased_at IS NULL)
    EXECUTE FUNCTION access_history_disabling();
CREATE TRIGGER target_account_disabling BEFORE UPDATE OF disabled_at ON target_account
    FOR EACH ROW EXECUTE FUNCTION access_history_disabling();
CREATE TRIGGER resource_disabling BEFORE UPDATE OF disabled_at ON resource
    FOR EACH ROW EXECUTE FUNCTION access_history_disabling();

-- An account was created when it was; a right or a rule is revoked once,
-- now, for good.
CREATE FUNCTION access_history_fixed() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_user = 'ostena_app' THEN
        RAISE EXCEPTION '% % : the past does not change', TG_TABLE_NAME, OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION access_history_revocation() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_user = 'ostena_app' THEN
        NEW.revoked_at := now();
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER app_user_created BEFORE UPDATE ON app_user
    FOR EACH ROW WHEN (OLD.created_at IS DISTINCT FROM NEW.created_at AND NEW.erased_at IS NULL)
    EXECUTE FUNCTION access_history_fixed();
CREATE TRIGGER access_right_revoked BEFORE UPDATE ON access_right
    FOR EACH ROW WHEN (OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL)
    EXECUTE FUNCTION access_history_fixed();
CREATE TRIGGER access_rule_revoked BEFORE UPDATE ON access_rule
    FOR EACH ROW WHEN (OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL)
    EXECUTE FUNCTION access_history_fixed();
CREATE TRIGGER access_right_revocation BEFORE UPDATE ON access_right
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION access_history_revocation();
CREATE TRIGGER access_rule_revocation BEFORE UPDATE ON access_rule
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION access_history_revocation();

-- Migration 31, and the rule of an approval stays as long as the history
-- covers its range.
CREATE OR REPLACE FUNCTION access_rule_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.app_user u
                WHERE u.id = OLD.user_id AND u.erased_at IS NOT NULL) THEN
        RETURN OLD;
    END IF;
    IF OLD.request_id IS NULL
       OR OLD.valid_until IS NULL
       OR OLD.valid_until > extract(epoch FROM now())
       OR OLD.valid_until > (SELECT extract(epoch FROM s.known_since)
                               FROM public.access_history_start s) THEN
        RAISE EXCEPTION 'access_rule % : only the past rule of an approval is deleted', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END;
$$;

-- The service (ADR-0011, roles). A right is only revoked.
GRANT SELECT ON access_history, access_history_start TO ostena_app;
GRANT UPDATE (known_since) ON access_history_start TO ostena_app;
REVOKE UPDATE ON access_right FROM ostena_app;
GRANT UPDATE (revoked_at, revoked_by) ON access_right TO ostena_app;
