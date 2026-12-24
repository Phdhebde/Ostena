-- The open sessions of the portal can no longer be resumed: they end with
-- their connection, as before.
DROP TABLE web_app_cookie;
DROP TABLE web_app_session;
DROP TABLE gateway_ticket;
