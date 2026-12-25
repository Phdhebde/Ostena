-- Search in the history of the sessions (ADR-0046): keyed hashes of the
-- words of the recordings, never the words.

-- A period is a twelfth of a mean year since the Unix epoch, that of the
-- opening of the session. Its key hashes the words of its recordings, and is
-- wrapped by the master key of the recordings; it goes with the partition.
CREATE TABLE search_period (
    period      integer PRIMARY KEY CHECK (period >= 0),
    wrapped_key bytea   NOT NULL CHECK (octet_length(wrapped_key) = 61),
    key_kid     text    NOT NULL CHECK (key_kid ~ '^[0-9a-f]{16}$')
);

-- Some lines a session showed, one row each.
CREATE TABLE search_passage (
    period      integer NOT NULL,
    -- When its first line was shown, Unix seconds.
    at          bigint  NOT NULL,
    session_id  uuid    NOT NULL,
    -- Where it starts: a position of the replay (offset and number of the
    -- chunk), then bytes of clear text from there.
    file_offset bigint  NOT NULL CHECK (file_offset >= 0),
    chunk       bigint  NOT NULL CHECK (chunk >= 0),
    skip        integer NOT NULL CHECK (skip >= 0),
    -- The first 32 bits of the keyed hash of each word, once.
    words       integer[] NOT NULL
) PARTITION BY LIST (period);

CREATE INDEX search_passage_words ON search_passage USING gin (words);
CREATE INDEX search_passage_session ON search_passage (session_id);

-- The recordings whose words are in the index, and those still to read.
ALTER TABLE session_transcript ADD COLUMN indexed_at bigint CHECK (indexed_at > 0);
CREATE INDEX session_transcript_to_index ON session_transcript (sealed_at DESC)
    WHERE indexed_at IS NULL AND purged_at IS NULL AND state <> 'recording'
      AND format IN ('asciicast', 'web-jsonl');

-- The service owns no table (ADR-0011): it asks for a partition, and gives
-- back an empty one, through these two functions alone.
CREATE FUNCTION search_period_open(wanted integer, wrapped bytea, kid text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(8030606886061703170);
    INSERT INTO public.search_period (period, wrapped_key, key_kid)
        VALUES (wanted, wrapped, kid) ON CONFLICT DO NOTHING;
    IF FOUND THEN
        EXECUTE format('CREATE TABLE public.%I PARTITION OF public.search_passage FOR VALUES IN (%s)',
                       'search_passage_' || wanted, wanted);
    END IF;
END;
$$;

-- Whether the period went, its key with it: not while a recording of it is
-- in the index, nor while one is being read (its key is then locked).
CREATE FUNCTION search_period_close(ended integer) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    used boolean;
BEGIN
    PERFORM pg_advisory_xact_lock(8030606886061703170);
    PERFORM 1 FROM public.search_period WHERE period = ended FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    SELECT EXISTS (SELECT 1 FROM public.search_passage WHERE period = ended) INTO used;
    IF used THEN
        RETURN false;
    END IF;
    EXECUTE format('DROP TABLE public.%I', 'search_passage_' || ended);
    DELETE FROM public.search_period WHERE period = ended;
    RETURN true;
END;
$$;

REVOKE EXECUTE ON FUNCTION search_period_open(integer, bytea, text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION search_period_close(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION search_period_open(integer, bytea, text) TO ostena_app;
GRANT EXECUTE ON FUNCTION search_period_close(integer) TO ostena_app;

-- UPDATE of the key: to lock its row while a recording is read, and to wrap
-- it again under another master key.
GRANT SELECT, UPDATE (wrapped_key, key_kid) ON search_period TO ostena_app;
GRANT SELECT, INSERT, DELETE ON search_passage TO ostena_app;
