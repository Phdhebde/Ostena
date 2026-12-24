// The pages of the vault (ADR-0038, section 13): what can be used first,
// what needs someone first.
import { test } from "node:test";
import assert from "node:assert/strict";
import { byNeed, endedOnes, openOnes, standingOf, toHandle } from "../src/checkouts.ts";

const item = (id, state, expires_at = 10) => ({ id, state, expires_at });
const account = (name, state) => ({ resource: "srv", account: name, state });
const ready = (more = {}) => ({ status: "ready", certificate: false, rotation: true, failures: 0, ...more });

test("the approved requests come first, then the first to expire", () => {
  const items = [item("a", "pending", 5), item("b", "shown"), item("c", "approved", 30), item("d", "approved", 20)];
  assert.deepEqual(openOnes(items).map((i) => i.id), ["d", "c", "a"]);
  assert.deepEqual(endedOnes(items).map((i) => i.id), ["b"]);
});

test("what needs someone comes first", () => {
  const list = [
    account("fine", ready()),
    account("seen", ready({ rotates_at: 5 })),
    account("late", ready({ failures: 2, rotates_at: 5 })),
    account("lost", ready({ status: "incident", failures: 4 })),
    account("mute", undefined),
    account("none", ready({ status: "absent" })),
  ];
  assert.deepEqual(list.map(standingOf), ["ready", "seen", "failing", "incident", "unknown", "absent"]);
  assert.deepEqual(byNeed(list).map((a) => a.account), ["lost", "none", "late", "seen", "mute", "fine"]);
  assert.equal(toHandle(list), 2);
});
