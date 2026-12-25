-- Back to heads v1 only. A chain already signed by a hybrid key cannot go
-- back: an older core reads none of its heads v2, and nothing is ever
-- removed from the chain. The way back is then a backup made before the
-- change of key (docs/exploitation/audit-verification.md).

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM audit_head WHERE length(body) <> 182) THEN
        RAISE EXCEPTION 'la chaîne d''audit porte des têtes en double signature : retour impossible sans restaurer une sauvegarde antérieure au changement de clé';
    END IF;
END;
$$;

ALTER TABLE audit_head DROP CONSTRAINT audit_head_body_check;
ALTER TABLE audit_head ADD CONSTRAINT audit_head_body_check
    CHECK (length(body) = 182);
