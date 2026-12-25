// The form of the search in the history (ADR-0046).
import assert from "node:assert/strict";
import { test } from "node:test";

process.env.TZ = "Europe/Paris";
const { complete, dayStart, replayFrom, requestOf, reversed } = await import("../src/search.ts");

const empty = { query: "", everyone: false, reason: "", filter: "", from: "", until: "" };

test("a period holds both of its days, by the calendar", () => {
  // The clocks change on 2027-03-28: a day of 23 hours.
  const form = { ...empty, query: " iptables ", from: "2027-03-28", until: "2027-03-28" };
  const request = requestOf(form);
  assert.equal(request.query, "iptables");
  assert.equal(request.until - request.from, 23 * 3600);
  assert.equal(new Date(request.from * 1000).toISOString(), "2027-03-27T23:00:00.000Z");
});

test("a date that is not one bounds nothing", () => {
  for (const day of ["", "2027", "28/03/2027", "1960-01-01"]) {
    assert.equal(dayStart(day), undefined);
  }
});

test("only what is filled in is sent", () => {
  assert.deepEqual(requestOf({ ...empty, query: "a", reason: "gardée pour soi" }), { query: "a" });
  assert.deepEqual(requestOf({ ...empty, query: "a", everyone: true, reason: " incident 4211 ", filter: " web " }), {
    query: "a",
    everyone: true,
    reason: "incident 4211",
    filter: "web",
  });
});

test("the form is complete with words, a reason for everyone and an ordered period", () => {
  assert.equal(complete({ ...empty, query: "  " }), false);
  assert.equal(complete({ ...empty, query: "a" }), true);
  assert.equal(complete({ ...empty, query: "a", everyone: true, reason: "court" }), false);
  assert.equal(complete({ ...empty, query: "a", everyone: true, reason: "incident 4211" }), true);
  const backwards = { ...empty, query: "a", from: "2027-02-02", until: "2027-02-01" };
  assert.equal(reversed(backwards), true);
  assert.equal(complete(backwards), false);
});

test("the replay opens a little before the line", () => {
  assert.equal(replayFrom(10_000), 8_000);
  assert.equal(replayFrom(500), 0);
});
