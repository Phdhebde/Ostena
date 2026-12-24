-- A password that a person has seen must change: a former version would
-- keep it.
DO $$
BEGIN
    IF EXISTS (SELECT FROM rotation WHERE rotates_at IS NOT NULL) THEN
        RAISE EXCEPTION 'un mot de passe consulté n''a pas encore changé : ostena vault rotation status';
    END IF;
END
$$;
-- The sheets whose password may be shown are unknown to a former version,
-- which shows them as altered: ostena vault checkout forbid before.
ALTER TABLE rotation DROP COLUMN rotates_at;
DROP TABLE shown_secret;
