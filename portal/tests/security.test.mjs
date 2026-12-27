// The security page (ADR-0060): what the numbers of the core become.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_VIEWS } from "../src/admin-nav.ts";
import { fieldOf, questionsOf } from "../src/security.ts";
import { adminFr as french } from "../src/locales/admin.fr.ts";
import { adminEn as english } from "../src/locales/admin.en.ts";

const NOW = 1_798_300_000;
const DAY = 86_400;
const well = {
  at: NOW,
  administrators: { full: 2, total: 5 },
  people: { active: 40, inactive: 0 },
  accesses: { total: 90, unused: 0, powerful: 0 },
  reviews: { waiting: 0, last_closed_at: NOW - 30 * DAY },
  emergencies: { opened: 0, waiting: 0 },
  sessions: { ended: 12, recorded: 12 },
  vault: { configured: true, answered: true, total: 8, attention: 0 },
  journal: { signed_at: NOW - 60, timestamped_at: NOW - 60, unsigned: 0, incidents: 0 },
};
const told = (over) => Object.fromEntries(questionsOf({ ...well, ...over }).map((q) => [q.kind, [q.tone, q.answer, q.count, q.href]]));

test("nothing to look at when all is in order", () => {
  const all = questionsOf(well);
  assert.equal(all.length, 9);
  assert.deepEqual(all.filter((q) => q.tone !== "good"), []);
});

test("each number that is worth a look opens the page of these rows", () => {
  assert.deepEqual(told({ administrators: { full: 4, total: 4 } }).administrators, ["wait", "count", 4, "#administrators"]);
  const rights = told({ accesses: { total: 90, unused: 3, powerful: 2 } });
  assert.deepEqual(rights.unused, ["wait", "some", 3, "#rights/unused"]);
  assert.deepEqual(rights.powerful, ["wait", "some", 2, "#rights/powerful"]);
  assert.deepEqual(told({ people: { active: 40, inactive: 5 } }).inactive, ["wait", "some", 5, "#people/inactive"]);
  assert.deepEqual(told({ emergencies: { opened: 3, waiting: 1 } }).emergencies, ["wait", "waiting", 1, "#emergencies"]);
  assert.deepEqual(told({ emergencies: { opened: 3, waiting: 0 } }).emergencies, ["good", "read", 3, "#emergencies"]);
  assert.deepEqual(told({ sessions: { ended: 12, recorded: 10 } }).recorded, ["wait", "missing", 2, "#audit"]);
});

test("reviews: waiting, never led, too old", () => {
  assert.deepEqual(told({ reviews: { waiting: 4 } }).reviewed.slice(0, 3), ["wait", "waiting", 4]);
  assert.deepEqual(told({ reviews: { waiting: 0 } }).reviewed.slice(0, 2), ["wait", "never"]);
  assert.deepEqual(told({ reviews: { waiting: 0, last_closed_at: NOW - 200 * DAY } }).reviewed.slice(0, 2), ["wait", "last"]);
  assert.deepEqual(told({ accesses: { total: 0, unused: 0, powerful: 0 }, reviews: { waiting: 0 } }).reviewed.slice(0, 2), ["none", "nothing"]);
});

test("what is not known is never said to be in order", () => {
  assert.deepEqual(told({ vault: { configured: false, answered: false, total: 0, attention: 0 } }).vault.slice(0, 2), ["none", "absent"]);
  assert.deepEqual(told({ vault: { configured: true, answered: false, total: 8, attention: 0 } }).vault.slice(0, 2), ["wait", "silent"]);
  assert.deepEqual(told({ sessions: { ended: 0, recorded: 0 } }).recorded.slice(0, 2), ["none", "nothing"]);
  assert.deepEqual(told({ journal: { unsigned: 0, incidents: 0 } }).journal.slice(0, 2), ["wait", "unsigned"]);
  assert.deepEqual(told({ journal: { ...well.journal, incidents: 2 } }).journal.slice(0, 3), ["wait", "incidents", 2]);
});

test("those worth a look come first, and every answer has its words", () => {
  const states = [
    well,
    { ...well, accesses: { total: 0, unused: 0, powerful: 0 }, reviews: { waiting: 0 }, sessions: { ended: 0, recorded: 0 }, vault: { ...well.vault, configured: false } },
    { ...well, accesses: { total: 9, unused: 1, powerful: 1 }, reviews: { waiting: 0 }, vault: { ...well.vault, answered: false }, emergencies: { opened: 1, waiting: 0 } },
    { ...well, people: { active: 4, inactive: 1 }, reviews: { waiting: 1 }, vault: { ...well.vault, attention: 1 }, emergencies: { opened: 1, waiting: 1 } },
    { ...well, sessions: { ended: 4, recorded: 1 }, journal: { unsigned: 2, incidents: 0 } },
    { ...well, journal: { ...well.journal, incidents: 1 } },
  ];
  for (const state of states) {
    const tones = questionsOf(state).map((q) => q.tone === "wait");
    assert.deepEqual(tones, [...tones].sort((a, b) => Number(b) - Number(a)));
    for (const q of questionsOf(state)) {
      assert.ok(ADMIN_VIEWS.has(q.view), q.view);
      for (const texts of [french, english]) {
        for (const key of [`security.${q.kind}`, `security.${q.kind}.${q.answer}.one`, `security.${q.kind}.${q.answer}.other`]) {
          assert.ok(key in texts, key);
        }
        const wanted = `${texts[`security.${q.kind}.${q.answer}.one`]} ${texts[`security.${q.kind}.${q.answer}.other`]}`.match(/\{([a-z]+)\}/g) ?? [];
        for (const name of wanted.map((w) => w.slice(1, -1))) {
          assert.ok(name === "count" || name in q.numbers || (name === "when" && q.when !== undefined), `${q.kind} ${name}`);
        }
      }
    }
  }
});

test("a field of date and time holds the local time", () => {
  assert.equal(fieldOf(new Date(2026, 0, 5, 7, 3)), "2026-01-05T07:03");
});
