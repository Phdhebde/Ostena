// The reviews of the rights (ADR-0040, section 10): rights grouped by
// person whatever the pages, decisions cut to what the core takes, and the
// figures shown.
import { test } from "node:test";
import assert from "node:assert/strict";
import { batches, byPerson, daysLeft, keyOf, progress, refOf, remaining } from "../src/reviews.ts";

const right = (user, id) => ({ user_id: `id-${user}`, right: id, user, display_name: user.toUpperCase() });

test("a person cut by a page is whole again, a right twice is shown once", () => {
  const people = byPerson([right("ada", "1"), right("ada", "2"), right("bob", "1"), right("bob", "1"), right("ada", "3")]);
  assert.deepEqual(
    people.map((p) => [p.name, p.login, p.rights.map((r) => r.right)]),
    [
      ["ADA", "ada", ["1", "2", "3"]],
      ["BOB", "bob", ["1"]],
    ],
  );
  assert.deepEqual(byPerson([]), []);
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

test("days left before the deadline", () => {
  const day = 86_400;
  assert.equal(daysLeft(10 * day, 0), 10);
  assert.equal(daysLeft(10 * day, 1), 9);
  assert.equal(daysLeft(day - 1, 0), 0);
  assert.equal(daysLeft(0, 5 * day), 0);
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
