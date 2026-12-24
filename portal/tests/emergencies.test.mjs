// The emergency accesses (ADR-0039, section 11): offered only where a rule
// allows one and the access is closed now; none left out of the reviews.
import { test } from "node:test";
import assert from "node:assert/strict";
import { offered, reviewed, toReview } from "../src/emergencies.ts";

const access = (protocol, more = {}) => ({ protocol, browser: true, max_session_secs: 0, valid_until: 2, ...more });
const item = (id, state, more = {}) => ({ id, state, opened_at: 1, review_due_at: 10, overdue: false, ...more });

test("offered for an access closed now, under a rule that allows it", () => {
  const accesses = [
    access("ssh", { window_closed: true, emergency_secs: 3600 }),
    access("rdp", { window_closed: true }),
    access("vnc", { max_session_secs: 60 }),
  ];
  assert.deepEqual(
    offered({ resource: "srv", account: "root", accesses }).map((a) => a.protocol),
    ["ssh"],
  );
});

test("the late reviews come first, then the first due; one still open counts", () => {
  const items = [
    item("a", "to_review", { review_due_at: 30 }),
    item("b", "active", { review_due_at: 20 }),
    item("c", "reviewed", { review_due_at: 1 }),
    item("d", "to_review", { review_due_at: 40, overdue: true }),
  ];
  assert.deepEqual(toReview(items).map((e) => e.id), ["d", "b", "a"]);
  assert.deepEqual(reviewed(items).map((e) => e.id), ["c"]);
  // The list received is not reordered under the page.
  assert.deepEqual(items.map((e) => e.id), ["a", "b", "c", "d"]);
});
