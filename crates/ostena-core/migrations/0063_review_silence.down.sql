-- A review still open that keeps what nobody answered would suspend it once
-- the core before reads it: it is cancelled, which changes no access.
UPDATE review_campaign
   SET state = 'cancelled', closed_at = GREATEST(opened_at, extract(epoch FROM now())::bigint)
 WHERE keep_unanswered AND state = 'open';

-- The word known before for an access left at the deadline without answer.
ALTER TABLE review_item DISABLE TRIGGER review_item_guard;
UPDATE review_item SET decision = 'spared' WHERE decision = 'kept';
ALTER TABLE review_item ENABLE TRIGGER review_item_guard;
ALTER TABLE review_item
    DROP CONSTRAINT review_item_decision_check,
    ADD CONSTRAINT review_item_decision_check
        CHECK (decision IN ('confirmed', 'withdrawn', 'expired', 'gone', 'covered', 'spared'));

ALTER TABLE review_campaign DROP COLUMN keep_unanswered;
