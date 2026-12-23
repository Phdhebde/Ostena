-- The functions of the rights and the rules gain the clipboard, one name for
-- each way, and the redirection of the drives of the workstation
-- (ADR-0022): the grants of the desktops (RDP, VNC) carry them, the agent
-- enforces them. Nothing stored changes: no right gains a function.

ALTER TABLE access_right
    DROP CONSTRAINT access_right_functions_check,
    ADD CONSTRAINT access_right_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding', 'upload', 'download', 'write',
                                  'clipboard-to-target', 'clipboard-from-target',
                                  'drive-redirection']::text[]
               AND cardinality(functions) <= 10);

ALTER TABLE access_rule
    DROP CONSTRAINT access_rule_functions_check,
    ADD CONSTRAINT access_rule_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding', 'upload', 'download', 'write',
                                  'clipboard-to-target', 'clipboard-from-target',
                                  'drive-redirection']::text[]
               AND cardinality(functions) <= 10);
