-- The invitations not used are lost: `ostena core user set-password` and
-- `totp-enroll` give the factors. A cumulation accepted in the portal needs
-- `core.admin.allow_role_cumulation` again.
DROP TABLE user_invitation;
ALTER TABLE user_group DROP COLUMN created_by, DROP COLUMN display_name;
ALTER TABLE app_user DROP CONSTRAINT app_user_disabled_reason_state, DROP COLUMN disabled_reason;
REVOKE UPDATE (accepted) ON user_role FROM ostena_app;
ALTER TABLE user_role DROP COLUMN accepted;
