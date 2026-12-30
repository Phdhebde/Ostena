-- What the requests require and which sessions are watched, set in the
-- portal (ADR-0068): one permission more for the role `admin`.
CREATE OR REPLACE VIEW admin_permission AS
    SELECT r.user_id, p.permission, r.user_group_id, r.account_group_id
      FROM user_role r
      JOIN (VALUES
           ('admin', 'people.view'),
           ('admin', 'people.invite'),
           ('admin', 'people.unlock'),
           ('admin', 'people.disable'),
           ('admin', 'groups.change'),
           ('admin', 'roles.give'),
           ('admin', 'machines.view'),
           ('admin', 'machines.change'),
           ('admin', 'machines.accounts'),
           ('admin', 'gateways.manage'),
           ('admin', 'alerts.manage'),
           ('admin', 'requirements.manage'),
           ('admin', 'vault.view'),
           ('admin', 'reviews.launch'),
           ('policy', 'accesses.view'),
           ('policy', 'accesses.give'),
           ('policy', 'accesses.withdraw'),
           ('policy', 'requests.answer'),
           ('policy', 'passwords.approve'),
           ('policy', 'emergency.review'),
           ('policy', 'reviews.answer'),
           ('audit', 'journal.read'),
           ('audit', 'sessions.replay'),
           ('supervisor', 'sessions.view'),
           ('supervisor', 'sessions.observe'),
           ('supervisor', 'sessions.message'),
           ('supervisor', 'sessions.cut')) AS p (role, permission)
        ON p.role = r.role
     WHERE (r.permissions IS NULL OR p.permission = ANY (r.permissions))
       AND (r.valid_until IS NULL OR r.valid_until > extract(epoch FROM now()));
