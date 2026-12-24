-- Back without supervisors: the role is withdrawn from those who hold it,
-- and an order not yet followed is lost (its session goes on until its
-- deadline).
ALTER TABLE access_session DROP COLUMN cut_at;
DELETE FROM user_role WHERE role = 'supervisor';
ALTER TABLE user_role DROP CONSTRAINT user_role_role_check;
ALTER TABLE user_role
    ADD CONSTRAINT user_role_role_check CHECK (role IN ('admin', 'policy', 'audit'));
