-- The display name of a resource: what the portal shows in place of its
-- technical name ("Production database" for db-prod-03). Never used to
-- decide nor to reach a target: the access, its grant and the audit chain
-- keep the name of the resource. Not unique, set and cleared.

ALTER TABLE resource
    ADD COLUMN display_name text
        CHECK (char_length(display_name) BETWEEN 1 AND 64
               AND display_name !~ '[[:cntrl:]]');

GRANT UPDATE (display_name) ON resource TO ostena_app;
