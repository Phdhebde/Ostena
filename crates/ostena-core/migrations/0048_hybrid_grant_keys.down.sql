-- Back to grants v2 only: public keys are lost, that the core writes again
-- at its next start. The key set changes, so it takes a new version: the
-- agents then accept the grants v2 for every session again.
UPDATE grant_key_set SET version = nextval('push_version')
 WHERE EXISTS (SELECT FROM grant_hybrid_key);
DROP TABLE grant_hybrid_key;
