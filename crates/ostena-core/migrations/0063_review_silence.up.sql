-- What becomes of an access nobody answered about (ADR-0040, section 10,
-- and ADR-0056, section 10): suspended at the deadline, as before, or kept
-- and told, when the administrator who opened the review chose so.
--
-- The service has no UPDATE on this column: the choice is the one of the
-- opening.
ALTER TABLE review_campaign ADD COLUMN keep_unanswered boolean NOT NULL DEFAULT false;

-- `kept`: unanswered at the deadline of such a review, still in force.
ALTER TABLE review_item
    DROP CONSTRAINT review_item_decision_check,
    ADD CONSTRAINT review_item_decision_check
        CHECK (decision IN ('confirmed', 'withdrawn', 'expired', 'gone', 'covered', 'spared',
                            'kept'));
