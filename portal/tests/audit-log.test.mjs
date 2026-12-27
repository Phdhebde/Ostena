// The journal of the administration (ADR-0055): what the page asks, how an
// entry reads, and a name for every event of the core.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  FACETS, MAX_FILTERS, PRESETS, TOPICS, aboutOf, askedBy, byDay, columnsOf, countedIn, csvOf, detailsOf, followed, onServer, presetOf,
  readingOf, secondsOf, toggled, valueFor,
} from "../src/audit-log.ts";
import { adminEn } from "../src/locales/admin.en.ts";
import { adminFr } from "../src/locales/admin.fr.ts";
import { en } from "../src/locales/en.ts";
import { eventsEn } from "../src/locales/events.en.ts";
import { eventsFr } from "../src/locales/events.fr.ts";
import { fr } from "../src/locales/fr.ts";

const form = { filters: [], query: "", period: "all", from: "", until: "", span: null, background: false };
const ID = "3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c";
const entry = (fields, actor = { kind: "admin", name: "root", id: "x" }) => ({
  seq: 1, at: 1_798_200_000, event: "right.granted", topic: "rights", outcome: "success", actor, fields,
});

test("the form asks for what it shows, and no more", () => {
  const now = new Date(2026, 11, 26, 15, 30);
  const at = now.getTime() / 1000;
  assert.deepEqual(askedBy(form, now), {});
  assert.deepEqual(askedBy({ ...form, query: " alice ", background: true }, now), { query: "alice", background: true });
  // The label of a filter is for the page.
  const filters = [{ on: "actor", value: ID, label: "alice", not: true }, { on: "topic", value: "rights" }];
  assert.deepEqual(askedBy({ ...form, filters }, now), {
    filters: [{ on: "actor", value: ID, not: true }, { on: "topic", value: "rights" }],
  });
  assert.deepEqual(askedBy({ ...form, period: "quarter" }, now), { from: at - 900 });
  assert.deepEqual(askedBy({ ...form, period: "week" }, now), { from: at - 604_800 });
  const span = { from: 10, until: 20 };
  assert.deepEqual(askedBy({ ...form, period: "span", span }, now), span);
  assert.deepEqual(askedBy({ ...form, span }, now), {});
  // Both days included; dates left over from another choice are not sent.
  const midnight = (day) => new Date(2026, 11, day).getTime() / 1000;
  const days = { ...form, from: "2026-12-01", until: "2026-12-02" };
  assert.deepEqual(askedBy({ ...days, period: "days" }, now), { from: midnight(1), until: midnight(3) });
  assert.deepEqual(askedBy(days, now), {});
});

test("a filter comes, turns round and goes", () => {
  const keep = { on: "source", value: "192.0.2.7" };
  const out = { ...keep, not: true };
  assert.deepEqual(toggled([], keep), [keep]);
  assert.deepEqual(toggled([keep], keep), []);
  assert.deepEqual(toggled([keep], out), [out]);
  assert.deepEqual(toggled([out], out), []);
  assert.deepEqual(toggled([keep], { on: "target", value: "192.0.2.7" }).length, 2);
});

test("the searches at hand fit in a request and name real events", () => {
  for (const [name, filters] of Object.entries(PRESETS)) {
    assert.ok(filters.length <= MAX_FILTERS, name);
    assert.equal(presetOf(filters), name);
    for (const f of filters.filter((one) => one.on === "event")) {
      assert.ok(`event.${f.value}` in eventsFr, f.value);
    }
  }
  assert.equal(presetOf([{ on: "topic", value: "logins", not: true }]), undefined);
});

const at = (seconds, more = {}) => ({ ...entry([]), at: seconds, ...more });
const summary = {
  total: 2, complete: true, start: 1000, end: 1300, width: 100,
  buckets: [{ at: 1100, success: 1, refused: 1, failure: 0 }],
  facets: [
    { on: "outcome", values: [{ value: "success", count: 1 }, { value: "refused", count: 1 }] },
    { on: "source", values: [{ value: "192.0.2.7", count: 2 }], others: 3 },
  ],
};

test("the chart shows the empty whiles too", () => {
  assert.deepEqual(columnsOf(summary).map((c) => [c.at, c.success + c.refused]), [[1000, 0], [1100, 2], [1200, 0]]);
  // Something at the very end of the period has its column.
  const late = { ...summary, buckets: [{ at: 1300, success: 1, refused: 0, failure: 0 }] };
  assert.equal(columnsOf(late).length, 4);
  assert.equal(columnsOf({ ...summary, start: 5, end: 5, buckets: [] }).length, 1);
});

test("what comes while following is counted, and nothing shown changes in place", () => {
  const before = structuredClone(summary);
  const fresh = [at(1450, { outcome: "failure", source: "192.0.2.9" }), at(1110, { outcome: "refused", source: "192.0.2.7" })];
  const after = countedIn(summary, fresh);
  assert.deepEqual(summary, before);
  assert.equal(after.total, 4);
  assert.equal(after.end, 1451);
  assert.deepEqual(after.buckets.map((b) => [b.at, b.success, b.refused, b.failure]), [[1100, 1, 2, 0], [1400, 0, 0, 1]]);
  assert.deepEqual(after.facets[0].values.map((v) => [v.value, v.count]), [["refused", 2], ["success", 1], ["failure", 1]]);
  // A value that may be among the others is not taken for a new one.
  assert.deepEqual(after.facets[1].values, [{ value: "192.0.2.7", count: 3 }]);
  const shown = { entries: [at(1100)], tip: 5, summary };
  assert.deepEqual(followed(shown, { entries: [], tip: 9 }), { ...shown, tip: 9 });
  const all = followed(shown, { entries: fresh, tip: 9 });
  assert.equal(all.entries.length, 3);
  assert.equal(all.tip, 9);
  // Too much at once, or a chart too long: asked for again.
  assert.equal(followed(shown, { entries: fresh, tip: 9, next: 7 }), null);
  assert.equal(followed(shown, { entries: [at(90_000)], tip: 9 }), null);
});

test("an entry filters by what it says", () => {
  const one = at(1, { source: "192.0.2.7" });
  assert.deepEqual(FACETS.map((on) => valueFor(one, on)?.value), ["success", "rights", "right.granted", "x", undefined, "192.0.2.7"]);
  assert.deepEqual(valueFor(one, "actor"), { on: "actor", value: "x", label: "root" });
  assert.deepEqual(valueFor({ ...one, actor: { kind: "core", name: "core" } }, "actor"), { on: "actor", value: "core" });
});

test("a file for a spreadsheet holds text, never a formula", () => {
  assert.equal(csvOf([["a", "b;c"], ['say "x"', "=1+1"], ["@x", "l1\nl2"]], ";"), `\ufeffa;"b;c"\r\n"say ""x""";'=1+1\r\n'@x;"l1\nl2"\r\n`);
});

test("an entry says who and what it is about, once each", () => {
  assert.deepEqual(
    aboutOf(entry([
      { name: "account", value: "root" },
      { name: "account_id", value: "root@srv-lab01", id: ID },
      { name: "resource", value: "srv-lab01" },
      { name: "resource_id", value: ID },
      { name: "name" },
      { name: "user_id", value: "alice", id: "a" },
    ])),
    ["alice", "root@srv-lab01"],
  );
  // A right that already names the account.
  assert.deepEqual(aboutOf(entry([{ name: "right_id", value: "alice, root@srv" }, { name: "account_id", value: "root@srv" }])), ["alice, root@srv"]);
  // A role, in words; a trial, by the address tried.
  assert.deepEqual(aboutOf(entry([{ name: "role", value: "audit" }]), (f) => `<${f.value}>`), ["<audit>"]);
  assert.deepEqual(aboutOf(entry([{ name: "group_id", value: "paris", id: ID }, { name: "host", value: "10.0.0.7" }])), ["10.0.0.7", "paris"]);
  // Someone who acts on themselves is named once, as the one who did it.
  assert.deepEqual(aboutOf(entry([{ name: "user_id", value: "alice", id: "a" }], { kind: "user", name: "alice", id: "a" })), []);
  // Without an identifier on either side, nothing is taken for the actor.
  assert.deepEqual(aboutOf(entry([{ name: "name", value: "lab" }], { kind: "core" })), ["lab"]);
});

test("the details show a name once, and who typed on the server", () => {
  const names = (fields) => detailsOf(entry(fields)).map((f) => f.name);
  assert.deepEqual(
    names([
      { name: "account", value: "root" },
      { name: "account_id", value: "root@srv-lab01", id: ID },
      { name: "resource", value: "srv-lab01" },
      { name: "resource_id", value: "srv-lab01", id: ID },
      { name: "port", value: "22" },
    ]),
    ["account_id", "resource_id", "port"],
  );
  // A destination renamed since: both names count.
  assert.deepEqual(names([{ name: "resource", value: "old" }, { name: "resource_id", value: "new" }]), ["resource", "resource_id"]);
  assert.equal(onServer("peer:root"), "root");
  assert.equal(onServer("alice"), undefined);
  // Someone of the portal whose name was erased.
  assert.equal(onServer(`user:${ID}`), undefined);
});

test("times, durations and codes are read as such", () => {
  const reading = (name, value) => readingOf({ name, value });
  assert.equal(reading("valid_until", "1798300000"), "time");
  assert.equal(reading("expires_at", "1798300000"), "time");
  assert.equal(reading("max_session_secs", "3600"), "duration");
  assert.equal(reading("on_request", "true"), "yesno");
  assert.equal(reading("advice", "ADV-E004"), "code");
  assert.equal(reading("custody", "vault"), "word");
  assert.equal(reading("port", "22"), "text");
  assert.equal(readingOf({ name: "reason" }), "text");
  assert.equal(secondsOf("1798300000000"), 1_798_300_000);
  assert.equal(secondsOf("1798300000"), 1_798_300_000);
});

test("the entries of a day are together", () => {
  const at = (h, seq) => ({ ...entry([]), seq, at: new Date(2026, 11, 26, h).getTime() / 1000 });
  const days = byDay([at(23, 3), at(1, 2), at(-1, 1)]);
  assert.deepEqual(days.map((d) => d.entries.map((e) => e.seq)), [[3, 2], [1]]);
});

test("every event of the core has a name, in both languages", () => {
  const source = readFileSync(new URL("../../crates/ostena-audit/src/event.rs", import.meta.url), "utf8");
  const names = [...source.matchAll(/^ {4}\w+ => "([a-z0-9_.]+)",$/gm)].map((m) => m[1]);
  assert.ok(names.length > 200);
  // Those of the vault are in its own chain, but for the order to change a
  // password, which the core writes too.
  const both = ["vault.rotation_ordered"];
  const own = names.filter((n) => both.includes(n) || !/^(vault|secret)\./.test(n)).map((n) => `event.${n}`);
  for (const texts of [eventsFr, eventsEn]) {
    assert.deepEqual(own.filter((n) => !texts[n]), []);
    assert.deepEqual(Object.keys(texts).filter((n) => !own.includes(n)), []);
  }
});

test("the topics and the facets are those of the core", () => {
  const source = readFileSync(new URL("../../crates/ostena-common/src/api/journal.rs", import.meta.url), "utf8");
  const namesOf = (type) => {
    const start = source.indexOf(`impl ${type} {`);
    const own = source.slice(start, source.indexOf("\n}\n", start));
    return [...own.matchAll(/^ {12}Self::\w+ => "(\w+)",$/gm)].map((m) => m[1]);
  };
  assert.deepEqual([...TOPICS], namesOf("JournalTopic"));
  assert.deepEqual([...FACETS].sort(), namesOf("JournalFacet").sort());
});

test("the texts of the administration replace none of the portal", () => {
  for (const [base, ...added] of [[fr, adminFr, eventsFr], [en, adminEn, eventsEn]]) {
    const all = added.flatMap((texts) => Object.keys(texts));
    assert.deepEqual(all.filter((k) => k in base), []);
    assert.equal(new Set(all).size, all.length);
  }
});
