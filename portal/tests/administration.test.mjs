// What someone may administer, as the pages show and send it (ADR-0057).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  AREAS,
  PRESETS,
  besides,
  changed,
  choiceOf,
  completed,
  freed,
  grantsOf,
  limited,
  presetsOf,
  scopeOf,
  spoken,
  withPreset,
} from "../src/administration.ts";

const held = (...p) => new Set(p);
const none = () => choiceOf([]);

test("every permission of the core has its place, once", () => {
  const api = JSON.parse(readFileSync(new URL("../../crates/ostena-core/api/openapi.json", import.meta.url), "utf8"));
  const shown = AREAS.flatMap((a) => a.permissions);
  assert.deepEqual([...shown].sort(), [...api.components.schemas.Permission.enum].sort());
  assert.equal(new Set(shown).size, shown.length);
});

test("reading goes with acting, both ways", () => {
  assert.deepEqual([...changed(held(), ["people.invite"], true)].sort(), ["people.invite", "people.view"]);
  assert.deepEqual([...changed(held("people.view", "people.invite", "journal.read"), ["people.view"], false)], ["journal.read"]);
  assert.deepEqual(spoken(held("people.view", "people.invite")), ["people.invite"]);
  assert.deepEqual(spoken(held("people.view")), ["people.view"]);
});

test("ready-made roles are named, the rest is told", () => {
  assert.deepEqual(presetsOf(held(...PRESETS.full)), ["full"]);
  assert.deepEqual(presetsOf(held(...PRESETS.full, ...PRESETS.auditor)), ["full", "auditor"]);
  // The role of before ADR-0057 keeps a name of its own.
  assert.deepEqual(presetsOf(held(...PRESETS.admin)), ["admin"]);
  assert.deepEqual(besides(held(...PRESETS.admin)), []);
  const some = changed(held(...PRESETS.support), ["journal.read"], true);
  assert.deepEqual(presetsOf(some), ["support"]);
  assert.deepEqual(besides(some), ["journal.read"]);
  // Taking one away keeps what the others hold.
  const both = withPreset(withPreset(held(), "support", true), "machines", true);
  assert.deepEqual([...withPreset(both, "machines", false)].sort(), [...PRESETS.support].sort());
  assert.equal(withPreset(held(...PRESETS.full), "full", false).size, 0);
});

test("a role with all it holds is sent whole, a part as a list", () => {
  assert.deepEqual(grantsOf({ ...none(), held: held(...PRESETS.full) }), [{ role: "admin" }, { role: "policy" }]);
  assert.deepEqual(grantsOf({ ...none(), held: held("people.view", "people.unlock"), until: { admin: 9, policy: 9 } }), [
    { role: "admin", permissions: ["people.view", "people.unlock"], valid_until: 9 },
  ]);
  const read = [
    { role: "policy", permissions: ["accesses.view"], scope: "g", scope_name: "Web", valid_until: 5 },
    { role: "audit" },
  ];
  assert.deepEqual(grantsOf(choiceOf(read)), [
    { role: "policy", permissions: ["accesses.view"], scope: "g", valid_until: 5 },
    { role: "audit" },
  ]);
});

test("a group limits a whole role, and what cannot be limited goes", () => {
  const { choice, gone } = limited({ ...none(), held: held(...PRESETS.accesses) }, "machines", "g");
  assert.deepEqual(gone, ["reviews.answer", "emergency.review", "passwords.approve"]);
  assert.equal(scopeOf(choice, "machines"), "g");
  assert.deepEqual(grantsOf(choice)[0].permissions, ["accesses.view", "accesses.give", "accesses.withdraw", "requests.answer"]);
  // Ticked again: everywhere again, and it is told.
  const again = freed({ ...choice, held: changed(choice.held, ["reviews.answer"], true) });
  assert.deepEqual(again.kinds, ["machines"]);
  assert.equal(scopeOf(again.choice, "machines"), "");
  assert.deepEqual(freed(choice).kinds, []);
});

test("different groups are told apart", () => {
  const two = choiceOf([
    { role: "policy", permissions: ["accesses.view"], scope: "a" },
    { role: "supervisor", permissions: ["sessions.view"], scope: "b" },
  ]);
  assert.equal(scopeOf(two, "machines"), null);
  assert.equal(scopeOf(two, "people"), "");
});

test("a missing permission is added with its role, for a time", () => {
  assert.deepEqual(completed([{ role: "admin" }], "accesses.give", 50), [{ role: "admin" }, { role: "policy", valid_until: 50 }]);
  // Held in part: the end stays the one it had.
  assert.deepEqual(completed([{ role: "policy", permissions: ["accesses.view"] }], "accesses.give", 50), [{ role: "policy" }]);
});
