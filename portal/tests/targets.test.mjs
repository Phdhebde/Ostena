// The destinations of the home page (ADR-0037): the name shown, the access
// a click opens, the search as people type, the last used first.
import assert from "node:assert/strict";
import { test } from "node:test";
import { byLastUse, isAway, mainAccess, matches, nameOf, techOf } from "../src/targets.ts";

const access = (protocol, more = {}) => ({
  protocol,
  browser: true,
  max_session_secs: 3600,
  valid_until: 1,
  ...more,
});
const item = (resource, accesses, display_name) => ({
  resource,
  account: "adm",
  accesses,
  ...(display_name === undefined ? {} : { display_name }),
});

test("the display name is shown, the technical name stays", () => {
  const named = item("srv-01", [], "Serveur de la compta");
  assert.equal(nameOf(named), "Serveur de la compta");
  assert.equal(techOf(named), "adm@srv-01");
  assert.equal(nameOf(item("srv-01", [])), "srv-01");
});

test("a click opens the desktop first, then what the browser can open", () => {
  assert.equal(mainAccess(item("a", [access("ssh"), access("rdp")]))?.protocol, "rdp");
  assert.equal(mainAccess(item("a", [access("rdp", { browser: false }), access("ssh")]))?.protocol, "ssh");
  assert.equal(mainAccess(item("a", [access("rdp", { browser: false })]))?.browser, false);
});

test("another network opens nothing, and asking changes nothing", () => {
  const away = access("ssh", { elsewhere: true });
  assert.equal(mainAccess(item("a", [away])), null);
  assert.equal(isAway(item("a", [away])), true);
  assert.equal(isAway(item("a", [away, access("rdp", { window_closed: true })])), false);
  assert.equal(mainAccess(item("a", [access("rdp", { elsewhere: true }), access("ssh")]))?.protocol, "ssh");
});

test("a closed window opens nothing", () => {
  assert.equal(mainAccess(item("a", [access("ssh", { window_closed: true })])), null);
  assert.equal(mainAccess(item("a", [access("rdp", { window_closed: true }), access("ssh")]))?.protocol, "ssh");
});

test("the search ignores case, accents and the order of the words", () => {
  const paie = item("srv-01", [], "Accès à la paie");
  assert.ok(matches(paie, "PAIE acces"));
  assert.ok(matches(paie, "srv-01"));
  assert.ok(matches(paie, ""));
  assert.ok(!matches(paie, "compta"));
});

test("the last opened come first, the others keep their order", () => {
  const items = [item("a", []), item("b", []), item("c", [])];
  const opened = [items[2], items[1], items[2]];
  assert.deepEqual(byLastUse(items, opened).map((i) => i.resource), ["c", "b", "a"]);
  assert.deepEqual(byLastUse(items, []).map((i) => i.resource), ["a", "b", "c"]);
});
