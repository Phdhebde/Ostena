-- The index is made again from the recordings by the migration up.
DROP FUNCTION search_period_close(integer);
DROP FUNCTION search_period_open(integer, bytea, text);
DROP INDEX session_transcript_to_index;
ALTER TABLE session_transcript DROP COLUMN indexed_at;
DROP TABLE search_passage;
DROP TABLE search_period;
