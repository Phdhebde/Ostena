-- Back to the previous migration (ADR-0011, reversible migrations): the
-- web applications no longer have an authentication played by the agent.

ALTER TABLE resource
    DROP CONSTRAINT resource_web_auth_complete,
    DROP COLUMN web_auth_params,
    DROP COLUMN web_auth;
