-- Back to the previous migration (ADR-0011, reversible migrations): schema
-- 36 knows no SCIM. The clients, their tokens and what the providers said
-- are lost.
--
-- A departure stays one: the logins of schema 36 enable an account again
-- when its provider asserts it, unless an administrator disabled it. The
-- people SCIM declared inactive are left as an administrator would have.
UPDATE app_user u SET directory_disabled = false
  FROM scim_user s
 WHERE s.user_id = u.id AND s.departed_at IS NOT NULL AND u.directory_disabled;

DROP FUNCTION scim_presents(uuid);
DROP TABLE scim_group;
DROP TABLE scim_user;
DROP TABLE scim_token;
DROP TABLE scim_client;
DROP FUNCTION scim_client_revoked();
DROP FUNCTION scim_user_federated();
