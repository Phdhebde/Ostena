-- Largest file transferred (ADR-0022): an optional limit of the rights and
-- of the allowing rules that grant a file transfer, in whole MiB, for each
-- file and each way. The core signs it in the grant (ADR-0004), whose field
-- holds 1 to 65535; the agent enforces it. NULL: no limit, as before.
--
-- The grant keeps the limit it was signed with: the core compares it with
-- the rules in force when the session opens and while it runs.

ALTER TABLE access_right
    ADD COLUMN max_file_mib integer CHECK (max_file_mib BETWEEN 1 AND 65535);
ALTER TABLE access_rule
    ADD COLUMN max_file_mib integer CHECK (max_file_mib BETWEEN 1 AND 65535),
    ADD CONSTRAINT access_rule_max_file_of_allow
        CHECK (max_file_mib IS NULL OR effect = 'allow');
ALTER TABLE access_grant
    ADD COLUMN max_file_mib integer CHECK (max_file_mib BETWEEN 1 AND 65535);
