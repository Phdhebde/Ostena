-- Back to the previous migration (ADR-0011, reversible migrations): schema
-- 33 knows neither two approvals, nor tickets, nor the functions of the
-- desktops in a request. The rules created by approvals stay, as written.

-- A pending request that one approval would now be enough for, or that
-- would lose its ticket or functions, is withdrawn: it is asked again. As
-- soon as a requirement exists, every pending request is: one recorded
-- before it was set may carry less than it requires.
UPDATE access_request q
   SET state = 'cancelled', ended_at = extract(epoch FROM now())::bigint
 WHERE q.state = 'pending'
   AND (q.approvals_required > 1
        OR q.ticket IS NOT NULL
        OR NOT q.functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                    'x11-forwarding']::text[]
        OR EXISTS (SELECT 1 FROM access_request_approval a WHERE a.request_id = q.id)
        OR EXISTS (SELECT 1 FROM approval_requirement));

-- As in migration 31.
CREATE OR REPLACE FUNCTION account_held(uuid) RETURNS boolean LANGUAGE sql STABLE
    SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.retention_hold h
          JOIN public.access_session s ON s.id = h.session_id
          JOIN public.access_grant g ON g.jti = s.jti
          JOIN public.login_session l ON l.id = g.login_session_id
          LEFT JOIN public.access_rule r ON r.id = g.rule_id
          LEFT JOIN public.access_request q ON q.id = r.request_id
         WHERE l.user_id = $1 OR q.decided_by = $1)
$$;

DROP TRIGGER access_request_ticket ON access_request;
DROP FUNCTION access_request_ticket();
DROP TRIGGER access_request_approvals ON access_request;
DROP FUNCTION access_request_approvals();
DROP TABLE access_request_approval;
DROP FUNCTION access_request_approval_reason();
DROP TABLE approval_requirement;

REVOKE UPDATE (approvals_required, ticket) ON access_request FROM ostena_app;
UPDATE access_request
   SET functions = ARRAY(SELECT f FROM unnest(functions) f
                          WHERE f IN ('transfer', 'port-forwarding', 'agent-forwarding',
                                      'x11-forwarding'))
 WHERE NOT functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                              'x11-forwarding']::text[];
ALTER TABLE access_request
    DROP CONSTRAINT access_request_id_requester,
    DROP COLUMN ticket,
    DROP COLUMN approvals_required,
    DROP CONSTRAINT access_request_functions_check,
    ADD CONSTRAINT access_request_functions_check
        CHECK (functions <@ ARRAY['transfer', 'port-forwarding', 'agent-forwarding',
                                  'x11-forwarding']::text[]
               AND cardinality(functions) <= 4);
