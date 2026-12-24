-- The sessions of the portal go on over another connection, on this core or
-- on the other one of the pair (ADR-0041, section 9).
--
-- `gateway_ticket` ties an open terminal or desktop to the page that shows
-- it: the SHA-256 of 256 random bits that only this page holds, in memory.
-- One row for each session, whose ticket is replaced by each resumption, in
-- the transaction that records it: a ticket is used once.
--
-- `web_app_session` and `web_app_cookie` are what the core must know to go
-- on relaying a web application: the label of its public hosts, and the
-- SHA-256 of the cookie of each host. The values are never stored.

CREATE TABLE gateway_ticket (
    session_id       uuid    PRIMARY KEY REFERENCES access_session (id) ON DELETE CASCADE,
    login_session_id uuid    NOT NULL REFERENCES login_session (id) ON DELETE CASCADE,
    ticket_sha256    bytea   NOT NULL UNIQUE CHECK (octet_length(ticket_sha256) = 32),
    resumptions      integer NOT NULL DEFAULT 0 CHECK (resumptions >= 0)
);
CREATE INDEX gateway_ticket_login ON gateway_ticket (login_session_id);

CREATE TABLE web_app_session (
    session_id       uuid     PRIMARY KEY REFERENCES access_session (id) ON DELETE CASCADE,
    login_session_id uuid     NOT NULL REFERENCES login_session (id) ON DELETE CASCADE,
    label            text     NOT NULL UNIQUE CHECK (label ~ '^[a-z2-7]{26}$'),
    hosts            smallint NOT NULL CHECK (hosts BETWEEN 1 AND 16),
    entry            text     NOT NULL CHECK (char_length(entry) BETWEEN 1 AND 256),
    -- As in `web_session`: the source the cookies are bound to.
    source           text     NOT NULL CHECK (char_length(source) BETWEEN 2 AND 45),
    ends_at          bigint   NOT NULL CHECK (ends_at > 0)
);
CREATE INDEX web_app_session_login ON web_app_session (login_session_id);

CREATE TABLE web_app_cookie (
    session_id    uuid     NOT NULL REFERENCES web_app_session (session_id) ON DELETE CASCADE,
    host          smallint NOT NULL CHECK (host BETWEEN 0 AND 15),
    cookie_sha256 bytea    NOT NULL CHECK (octet_length(cookie_sha256) = 32),
    PRIMARY KEY (session_id, host)
);

-- An application over for good is forgotten at once by the service.
GRANT SELECT, INSERT, UPDATE ON gateway_ticket TO ostena_app;
GRANT SELECT, INSERT, DELETE ON web_app_session TO ostena_app;
GRANT SELECT, INSERT, UPDATE ON web_app_cookie TO ostena_app;
