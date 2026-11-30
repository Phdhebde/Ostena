-- Re-authentication of a browser session at its identity provider
-- (ADR-0021, WEB-E007 for a federated session): an OIDC or SAML flow may
-- belong to an open login session. Its callback then confirms the user of
-- that session (same source, same subject, an authentication made after
-- the flow started) instead of opening a new session.

ALTER TABLE federated_flow
    ADD COLUMN login_session_id uuid REFERENCES login_session (id);
