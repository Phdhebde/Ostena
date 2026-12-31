-- Alerts outside the portal (ADR-0066): where they go, about what, and how
-- far each destination has followed the audit chain.
CREATE TABLE alert_destination (
    id            uuid    PRIMARY KEY,
    kind          text    NOT NULL CHECK (kind IN ('email', 'teams', 'webhook')),
    name          text    NOT NULL UNIQUE CHECK (char_length(name) BETWEEN 1 AND 128),
    -- Host and port, to read. The URL of a channel is a secret: it is in
    -- `address`, sealed by the core as the password or the key is.
    server        text    NOT NULL CHECK (char_length(server) BETWEEN 1 AND 300),
    address       bytea   NOT NULL,
    secret        bytea,
    -- PEM; null: the authorities of the system.
    authority     text    CHECK (char_length(authority) BETWEEN 1 AND 32768),
    classic_tls   boolean NOT NULL,
    topics        text[]  NOT NULL CHECK (
        cardinality(topics) BETWEEN 1 AND 6
        AND topics <@ ARRAY['requests', 'emergencies', 'gateways', 'expiring',
                            'accounts', 'health']::text[]),
    with_names    boolean NOT NULL,
    language      text    NOT NULL CHECK (language IN ('fr', 'en')),
    enabled       boolean NOT NULL,
    mail_security text    CHECK (mail_security IN ('tls', 'starttls')),
    sender        text    CHECK (char_length(sender) BETWEEN 3 AND 320),
    recipients    text[]  CHECK (cardinality(recipients) BETWEEN 1 AND 20),
    login         text    CHECK (char_length(login) BETWEEN 1 AND 256),
    -- The last record of the chain it was told about, or that needed
    -- nothing.
    told_seq      bigint  NOT NULL CHECK (told_seq >= 0),
    -- Unix seconds.
    next_at       bigint  NOT NULL DEFAULT 0,
    failures      integer NOT NULL DEFAULT 0,
    sent_at       bigint,
    failing_since bigint,
    error         text    CHECK (char_length(error) <= 512),
    created_by    text    NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 128),
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'email') = (mail_security IS NOT NULL AND sender IS NOT NULL
                               AND recipients IS NOT NULL)),
    CHECK (kind = 'email' OR login IS NULL)
);

-- Until when the accesses that end were told, one row.
CREATE TABLE alert_expiry (
    one        boolean PRIMARY KEY DEFAULT true CHECK (one),
    told_until bigint  NOT NULL
);

-- Since when a gateway that should answer does not; null: it answers.
ALTER TABLE agent ADD COLUMN silent_since bigint;

-- One permission more for the role `admin`.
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

GRANT SELECT, INSERT, UPDATE, DELETE ON alert_destination, alert_expiry TO ostena_app;
