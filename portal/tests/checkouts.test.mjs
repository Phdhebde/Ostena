// The pages of the vault (ADR-0038, section 13): what can be used first,
// what needs someone first.
import { test } from "node:test";
import assert from "node:assert/strict";
import { endedOnes, mayChange, nextOf, openOnes, outcomesOf, standingOf } from "../src/checkouts.ts";

const item = (id, state, expires_at = 10) => ({ id, state, expires_at });
const account = (name, state) => ({ resource: "srv", account: name, state });
const ready = (more = {}) => ({ status: "ready", certificate: false, rotation: true, failures: 0, ...more });

test("the approved requests come first, then the first to expire", () => {
  const items = [item("a", "pending", 5), item("b", "shown"), item("c", "approved", 30), item("d", "approved", 20)];
  assert.deepEqual(openOnes(items).map((i) => i.id), ["d", "c", "a"]);
  assert.deepEqual(endedOnes(items).map((i) => i.id), ["b"]);
});

test("an account says first what needs someone", () => {
  const says = (state) => standingOf(account("x", state));
  assert.equal(says(undefined), "unknown");
  assert.equal(says(ready()), "ready");
  assert.equal(says(ready({ rotates_at: 5 })), "seen");
  assert.equal(says(ready({ failures: 2, rotates_at: 5 })), "failing");
  assert.equal(says(ready({ status: "rotating" })), "rotating");
  assert.equal(says(ready({ status: "rotating", failures: 1 })), "failing");
  assert.equal(says(ready({ status: "incident", failures: 4 })), "incident");
});

test("when the vault changes it next", () => {
  const next = (state) => nextOf(account("x", state), 1_000);
  assert.deepEqual(next(ready({ rotates_at: 2_000 })), { kind: "at", when: 2_000 });
  assert.deepEqual(next(ready({ changed_at: 900, every_days: 1 })), { kind: "at", when: 87_300 });
  assert.deepEqual(next(ready({ rotates_at: 900 })), { kind: "soon" });
  assert.deepEqual(next(ready()), { kind: "rule" });
  assert.deepEqual(next(ready({ rotation: false })), { kind: "hand" });
  assert.deepEqual(next(ready({ rotation: false, certificate: true })), { kind: "session" });
  assert.equal(next(ready({ status: "absent" })), null);
  assert.equal(next(undefined), null);
});

test("a change is asked for where the vault can make it", () => {
  const may = (state) => mayChange(account("x", state));
  assert.ok(may(ready()) && may(ready({ failures: 3 })) && may(ready({ rotates_at: 5 })));
  for (const state of [ready({ rotation: false }), ready({ certificate: true }), ready({ status: "rotating" }), ready({ status: "incident" }), undefined]) {
    assert.ok(!may(state));
  }
});

test("what became of an order, counted", () => {
  const results = ["blocked", "ordered", "ordered"].map((outcome) => ({ id: outcome, outcome }));
  assert.deepEqual(outcomesOf(results), [
    { outcome: "ordered", count: 2 },
    { outcome: "blocked", count: 1 },
  ]);
});
