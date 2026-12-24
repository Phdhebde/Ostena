-- Back to the previous migration (ADR-0011, reversible migrations): schema
-- 35 knows no farm. The farms are lost: the agents refuse the redirections
-- of these resources again (`RDP-E013`).
REVOKE UPDATE (rdp_load_balance_info) ON resource FROM ostena_app;
ALTER TABLE resource
    DROP CONSTRAINT resource_rdp_load_balance_info,
    DROP COLUMN rdp_load_balance_info;
DROP TABLE rdp_farm_member;
