// The journal of the administration (ADR-0055): what the page asks, how an
// entry reads, and a name for every event of the core.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { TOPICS, aboutOf, askedBy, byDay, detailsOf, onServer, readingOf, secondsOf } from "../src/audit-log.ts";
import { adminEn } from "../src/locales/admin.en.ts";
import { adminFr } from "../src/locales/admin.fr.ts";
import { en } from "../src/locales/en.ts";
import { eventsEn } from "../src/locales/events.en.ts";
import { eventsFr } from "../src/locales/events.fr.ts";
import { fr } from "../src/locales/fr.ts";

const form = { topic: "changes", query: "", period: "all", from: "", until: "" };
const ID = "3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c";
const entry = (fields, actor = { kind: "admin", name: "root", id: "x" }) => ({
  seq: 1, at: 1_798_200_000, event: "right.granted", topic: "rights", outcome: "success", actor, fields,
});

test("the form asks for what it shows, and no more", () => {
  const now = new Date(2026, 11, 26, 15, 30);
  assert.deepEqual(askedBy(form, now), {});
  assert.deepEqual(askedBy({ ...form, topic: "rights", query: " alice " }, now), { topic: "rights", query: "alice" });
  const midnight = (day) => new Date(2026, 11, day).getTime() / 1000;
  assert.deepEqual(askedBy({ ...form, period: "today" }, now), { from: midnight(26) });
  assert.deepEqual(askedBy({ ...form, period: "week" }, now), { from: midnight(20) });
  // Both days included; dates left over from another choice are not sent.
  const days = { ...form, from: "2026-12-01", until: "2026-12-02" };
  assert.deepEqual(askedBy({ ...days, period: "days" }, now), { from: midnight(1), until: midnight(3) });
  assert.deepEqual(askedBy(days, now), {});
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
  // Those of the vault are in its own chain.
  const own = names.filter((n) => !/^(vault|secret)\./.test(n)).map((n) => `event.${n}`);
  for (const texts of [eventsFr, eventsEn]) {
    assert.deepEqual(own.filter((n) => !texts[n]), []);
    assert.deepEqual(Object.keys(texts).filter((n) => !own.includes(n)), []);
  }
});

test("the topics are those of the core", () => {
  const source = readFileSync(new URL("../../crates/ostena-common/src/api/journal.rs", import.meta.url), "utf8");
  const names = [...source.matchAll(/^ {12}Self::\w+ => "(\w+)",$/gm)].map((m) => m[1]);
  assert.deepEqual([...TOPICS], names);
});

test("the texts of the administration replace none of the portal", () => {
  for (const [base, ...added] of [[fr, adminFr, eventsFr], [en, adminEn, eventsEn]]) {
    const all = added.flatMap((texts) => Object.keys(texts));
    assert.deepEqual(all.filter((k) => k in base), []);
    assert.equal(new Set(all).size, all.length);
  }
});
