// The reviews of the rights (ADR-0040, section 10): the order of the
// answers, decisions cut to what the core takes, and the
// figures shown.
import { test } from "node:test";
import assert from "node:assert/strict";
import { batches, inOrder, keyOf, progress, refOf, remaining, usedLately } from "../src/reviews.ts";

const right = (user, id) => ({ user_id: `id-${user}`, right: id, user, display_name: user.toUpperCase() });

test("those nobody uses come first, a right twice is shown once", () => {
  const used = (id, last_used_at, dormant = false) => ({ ...right("ada", id), last_used_at, dormant });
  const all = [used("new", 900), used("old", 100), used("never", null), used("idle", 50, true), used("old", 100)];
  assert.deepEqual(inOrder(all).map((r) => r.right), ["idle", "never", "old", "new"]);
  assert.deepEqual(inOrder([]), []);
});

test("used lately: within thirty days", () => {
  const day = 86_400;
  assert.equal(usedLately({ last_used_at: 71 * day }, 100 * day), true);
  assert.equal(usedLately({ last_used_at: 70 * day }, 100 * day), false);
  assert.equal(usedLately({ last_used_at: null }, 100 * day), false);
});

test("the same rule given to two people makes two rights", () => {
  assert.notEqual(keyOf(right("ada", "1")), keyOf(right("bob", "1")));
});

test("the core is told the two identifiers and nothing else", () => {
  assert.deepEqual(refOf(right("ada", "1")), { user_id: "id-ada", right: "1" });
});

test("no decision is larger than the core takes, and none is lost", () => {
  const items = Array.from({ length: 401 }, (_, i) => i);
  const cut = batches(items, 200);
  assert.deepEqual(cut.map((b) => b.length), [200, 200, 1]);
  assert.deepEqual(cut.flat(), items);
  assert.deepEqual(batches([], 200), []);
});

test("100 % only when everything is decided", () => {
  assert.equal(progress({ rights: 1000, undecided: 1000 }), 0);
  assert.equal(progress({ rights: 1000, undecided: 1 }), 99);
  assert.equal(progress({ rights: 1000, undecided: 0 }), 100);
  assert.equal(progress({ rights: 0, undecided: 0 }), 100);
});

test("what is left over every campaign", () => {
  assert.equal(remaining([]), 0);
  assert.equal(remaining([{ undecided: 2 }, { undecided: 3 }]), 5);
});
