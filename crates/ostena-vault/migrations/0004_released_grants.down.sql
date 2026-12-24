-- Forgets the grants already served. Harmless: the vault starts sealed, and
-- refuses every grant older than its unsealing.
DROP TABLE released_grant;
