-- Back to migration 11 (ADR-0011, reversible migrations). The flows, the
-- replay identifiers and the WebAuthn authenticators go; the browser
-- sessions lose their provider. A user of a provider has no DN and cannot
-- exist in the schema of migration 11: they become disabled local accounts
-- named `source.identifier`, as migration 9 does when it is reverted. If
-- such a name is taken, the migration fails and changes nothing.

REVOKE ALL ON webauthn_credential FROM ostena_app;
REVOKE ALL ON federated_replay FROM ostena_app;
REVOKE ALL ON federated_flow FROM ostena_app;

DROP TABLE webauthn_credential;
DROP TABLE federated_replay;
DROP TABLE federated_flow;

DROP INDEX web_session_idp;
ALTER TABLE web_session
    DROP CONSTRAINT web_session_federated_check,
    DROP COLUMN idp_session,
    DROP COLUMN idp_subject,
    DROP COLUMN identity_source,
    DROP COLUMN second_factor_pending;

UPDATE app_user
   SET name = replace(name, '/', '.'),
       source = 'local',
       external_id = NULL,
       directory_disabled = false,
       state = 'disabled',
       disabled_at = coalesce(disabled_at, now())
 WHERE source <> 'local' AND directory_dn IS NULL;

ALTER TABLE app_user
    DROP CONSTRAINT app_user_directory_check,
    ADD CONSTRAINT app_user_directory_check CHECK (
        (source = 'local') = (external_id IS NULL)
        AND (source = 'local') = (directory_dn IS NULL)
        AND (NOT directory_disabled OR (source <> 'local' AND state = 'disabled'))
    );
