-- Erasure of the accounts (ADR-0033, section 7): a disabled account loses
-- its password digest, its TOTP secret and its WebAuthn keys; past
-- `core.retention.accounts_days`, or on `ostena core user erase`, it is
-- erased. What is still kept and refers to it (login sessions, grants,
-- decided access requests) keeps an anonymous row, reduced to its UUID,
-- removed once nothing refers to it.
--
-- `erased_at`: when the row was emptied, Unix seconds.
--
-- `source_gone_at` (users of a directory or of an identity provider): since
-- when the refusal of the account by its source is established, Unix
-- seconds; NULL as long as the source presents the account as active. An
-- explicit refusal (disabled, expired) counts at once; an absence, a lock
-- or a lost group, which an incident of the directory also gives, only
-- after three days: the value is then in the future.

ALTER TABLE app_user
    ADD COLUMN erased_at      bigint CHECK (erased_at > 0),
    ADD COLUMN source_gone_at bigint CHECK (source_gone_at > 0);

-- The accounts their source had disabled: established in three days, unless
-- the next synchronisation says so before.
UPDATE app_user SET source_gone_at = extract(epoch FROM now())::bigint + 259200
 WHERE directory_disabled;

-- The rows emptied before a return to migration 30 and back.
UPDATE app_user SET erased_at = extract(epoch FROM disabled_at)::bigint
 WHERE state = 'disabled' AND source = 'local' AND name = id::text
   AND display_name = 'compte effacé';

ALTER TABLE app_user
    ADD CONSTRAINT app_user_source_gone_check
        CHECK (source_gone_at IS NULL OR source <> 'local'),
    -- Nothing of the person is left in an erased row.
    ADD CONSTRAINT app_user_erased_check CHECK (
        erased_at IS NULL
        OR (state = 'disabled' AND source = 'local' AND name = id::text
            AND display_name = 'compte effacé' AND synced_at IS NULL)
    );

CREATE INDEX app_user_disabled ON app_user (disabled_at) WHERE state = 'disabled';
CREATE INDEX access_request_decider ON access_request (decided_by)
    WHERE decided_by IS NOT NULL;

-- Whether a litigation hold needs the account: one of its access sessions
-- is held, or a held session was opened under a request it decided.
CREATE FUNCTION account_held(uuid) RETURNS boolean LANGUAGE sql STABLE
    SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.retention_hold h
          JOIN public.access_session s ON s.id = h.session_id
          JOIN public.access_grant g ON g.jti = s.jti
          JOIN public.login_session l ON l.id = g.login_session_id
          LEFT JOIN public.access_rule r ON r.id = g.rule_id
          LEFT JOIN public.access_request q ON q.id = r.request_id
         WHERE l.user_id = $1 OR q.decided_by = $1)
$$;

-- The guards of the service role, on the model of migration 30: it only
-- empties an account already disabled and not held, never changes an
-- emptied row, only deletes such a row, and only deletes the credentials
-- of a disabled account and the rights, rules and reasons of an erased one.
CREATE FUNCTION app_user_erasure() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.erased_at IS NULL THEN
            RAISE EXCEPTION 'app_user % : only an erased account is deleted', OLD.id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.erased_at IS NOT NULL THEN
        RAISE EXCEPTION 'app_user % : an erased account does not change', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.state <> 'disabled' OR public.account_held(OLD.id) THEN
        RAISE EXCEPTION 'app_user % : only a disabled account, not held, is erased', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER app_user_erasure BEFORE UPDATE ON app_user
    FOR EACH ROW WHEN (OLD.erased_at IS NOT NULL OR NEW.erased_at IS NOT NULL)
    EXECUTE FUNCTION app_user_erasure();
CREATE TRIGGER app_user_deletion BEFORE DELETE ON app_user
    FOR EACH ROW EXECUTE FUNCTION app_user_erasure();

CREATE FUNCTION credential_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.app_user u
                WHERE u.id = OLD.user_id AND u.state = 'active') THEN
        RAISE EXCEPTION '% : the credentials of an active account are not deleted', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER user_credential_deletion BEFORE DELETE ON user_credential
    FOR EACH ROW EXECUTE FUNCTION credential_deletion();
CREATE TRIGGER webauthn_credential_deletion BEFORE DELETE ON webauthn_credential
    FOR EACH ROW EXECUTE FUNCTION credential_deletion();

CREATE FUNCTION access_right_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.app_user u
                    WHERE u.id = OLD.user_id AND u.erased_at IS NOT NULL) THEN
        RAISE EXCEPTION 'access_right % : only the right of an erased account is deleted', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER access_right_deletion BEFORE DELETE ON access_right
    FOR EACH ROW EXECUTE FUNCTION access_right_deletion();

-- Migration 30, and the rules on an erased account.
CREATE OR REPLACE FUNCTION access_rule_deletion() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.app_user u
                WHERE u.id = OLD.user_id AND u.erased_at IS NOT NULL) THEN
        RETURN OLD;
    END IF;
    IF OLD.request_id IS NULL
       OR OLD.valid_until IS NULL
       OR OLD.valid_until > extract(epoch FROM now()) THEN
        RAISE EXCEPTION 'access_rule % : only the past rule of an approval is deleted', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
END;
$$;

-- The reason of a request is only ever replaced, and only for an erased
-- requester.
CREATE FUNCTION access_request_reason() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.reason <> 'motif effacé avec le compte'
       OR NOT EXISTS (SELECT 1 FROM public.app_user u
                       WHERE u.id = OLD.requester_id AND u.erased_at IS NOT NULL) THEN
        RAISE EXCEPTION 'access_request % : the reason only goes with its account', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER access_request_reason BEFORE UPDATE OF reason ON access_request
    FOR EACH ROW EXECUTE FUNCTION access_request_reason();

GRANT DELETE ON app_user, user_credential, webauthn_credential, access_right TO ostena_app;
GRANT UPDATE (reason) ON access_request TO ostena_app;
