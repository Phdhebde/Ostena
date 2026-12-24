-- Journal of the vault (ADR-0038, section 9): a chain of its own, in the
-- format of ADR-0012, append only.
--
-- The bodies are stored exactly as ostena-audit encodes them. As in the
-- core, the triggers stop the mistakes and the service, not the owner of
-- the schema: the integrity of the chain is cryptographic (hashes and
-- signed heads), checked by the vault and by `ostena audit verify`.

CREATE TABLE audit_record (
    seq         bigint      PRIMARY KEY CHECK (seq >= 1),
    -- ostena_audit::MIN_RECORD_LEN to MAX_RECORD_LEN.
    body        bytea       NOT NULL CHECK (octet_length(body) BETWEEN 73 AND 8192),
    hash        bytea       NOT NULL CHECK (octet_length(hash) = 32),
    event       text        NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_record_event ON audit_record (event, seq);

CREATE TABLE audit_head (
    head_no    bigint      PRIMARY KEY CHECK (head_no >= 1),
    record_seq bigint      NOT NULL REFERENCES audit_record,
    -- ostena_audit::HEAD_LEN.
    body       bytea       NOT NULL CHECK (octet_length(body) = 182),
    hash       bytea       NOT NULL CHECK (octet_length(hash) = 32),
    signed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_head_record ON audit_head (record_seq, head_no);

-- The key that signs the heads, drawn at the first unsealing and never
-- replaced: public half in clear, private half sealed under master key
-- `kid`, so available only while the vault is open.
CREATE TABLE audit_signing_key (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    public bytea NOT NULL CHECK (octet_length(public) = 65),
    kid bytea NOT NULL REFERENCES master_key,
    sealed bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION audit_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'table % en ajout seul : % refusé', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_record_append_only
    BEFORE UPDATE OR DELETE ON audit_record
    FOR EACH ROW EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER audit_record_no_truncate
    BEFORE TRUNCATE ON audit_record
    FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER audit_head_append_only
    BEFORE UPDATE OR DELETE ON audit_head
    FOR EACH ROW EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER audit_head_no_truncate
    BEFORE TRUNCATE ON audit_head
    FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only();

-- The next seq and the next head number, nothing else.
CREATE FUNCTION audit_record_next() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    expected bigint;
BEGIN
    SELECT coalesce(max(seq), 0) + 1 INTO expected FROM audit_record;
    IF NEW.seq <> expected THEN
        RAISE EXCEPTION 'audit_record : seq % au lieu de %', NEW.seq, expected
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION audit_head_next() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    expected bigint;
BEGIN
    SELECT coalesce(max(head_no), 0) + 1 INTO expected FROM audit_head;
    IF NEW.head_no <> expected THEN
        RAISE EXCEPTION 'audit_head : tête % au lieu de %', NEW.head_no, expected
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER audit_record_contiguous
    BEFORE INSERT ON audit_record
    FOR EACH ROW EXECUTE FUNCTION audit_record_next();
CREATE TRIGGER audit_head_contiguous
    BEFORE INSERT ON audit_head
    FOR EACH ROW EXECUTE FUNCTION audit_head_next();

GRANT SELECT, INSERT ON audit_record, audit_head TO ostena_vault_app;
-- The private half is sealed again with each new master key.
GRANT SELECT, INSERT, UPDATE (kid, sealed) ON audit_signing_key TO ostena_vault_app;
