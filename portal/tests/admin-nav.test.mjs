// The menu of the administration and its breadcrumb.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_VIEWS, PARTS, entriesOf, folds, partOf, pathOf } from "../src/admin-nav.ts";

const all = entriesOf({ permissions: ["roles.give"] });

test("every part of the menu is short, and the dashboard stands alone", () => {
  for (const part of PARTS) {
    const inside = all.filter((e) => e.part === part);
    assert.ok(inside.length >= 2 && inside.length <= 5, part);
  }
  assert.deepEqual(all.filter((e) => e.part === null).map((e) => e.view), ["overview"]);
});

test("the settings are together", () => {
  assert.deepEqual(all.filter((e) => e.part === "settings").map((e) => e.view), ["requirements", "alerts"]);
});

test("every page has a part, but the dashboard", () => {
  for (const view of ADMIN_VIEWS) {
    assert.equal(partOf(view) === null, view === "overview", view);
  }
});

test("a long menu folds, a short one shows everything", () => {
  assert.ok(folds(all));
  assert.ok(!folds(entriesOf({ permissions: ["people.view", "requests.answer"] })));
});

test("the breadcrumb goes through the entry of the menu", () => {
  assert.deepEqual(pathOf("groups", all), ["admin", "groups"]);
  assert.deepEqual(pathOf("alerts", all), ["alerts"]);
  // Who starts the checks without answering them has them as an entry.
  const starts = entriesOf({ permissions: ["reviews.launch"] });
  assert.deepEqual(pathOf("campaigns", starts), ["campaigns"]);
  assert.equal(partOf("campaigns"), "access");
});
