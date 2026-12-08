-- Authentication to the web applications (ADR-0030, PR 7b2): what the
-- agent plays on behalf of the user, with the account of the access and its
-- secret, kept on the agent (never in the core, never in the grant).
--
-- `web_auth` is `none`, `basic` (Authorization: Basic on every request),
-- `header` (`web_auth_params` = name, prefix) or `form` (`web_auth_params`
-- = path, username field, password field: posted once at the start of the
-- session, its cookies kept in the jar of the agent).

ALTER TABLE resource
    ADD COLUMN web_auth text NOT NULL DEFAULT 'none'
        CHECK (web_auth IN ('none', 'basic', 'header', 'form')),
    ADD COLUMN web_auth_params text[] NOT NULL DEFAULT '{}'
        CHECK (array_to_string(web_auth_params, ' ') !~ '[[:cntrl:]]'),
    ADD CONSTRAINT resource_web_auth_complete
        CHECK ((web_origins IS NOT NULL OR web_auth = 'none')
               AND cardinality(web_auth_params) = CASE web_auth
                   WHEN 'header' THEN 2 WHEN 'form' THEN 3 ELSE 0 END);
