// The pages of the rights (ADR-0052, section 5): what is shown, the
// functions put in and taken out, the hours, the address.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  best,
  dateField,
  endOfDay,
  endsSoon,
  holds,
  mainToggles,
  meaningful,
  pageOf,
  protocolsOf,
  rangeOf,
  shownRights,
  toggled,
  ways,
  windowOf,
} from "../src/rights.ts";

const NOW = 1_800_000_000;
const right = (over = {}) => ({
  id: "r",
  subject: { kind: "group", id: "g", name: "equipe-systemes", display_name: "Équipe systèmes" },
  target: { kind: "account", id: "a", name: "srv-db01", display_name: "Base de production", account: "root" },
  protocols: ["ssh"],
  effect: "allow",
  functions: [],
  on_request: false,
  ...over,
});

test("the filters and the search of the list", () => {
  const all = [
    right({ last_used_at: NOW }),
    right({ id: "soon", valid_until: NOW + 86_400, last_used_at: NOW }),
    right({ id: "julie", subject: { kind: "user", id: "u", name: "j.caron", display_name: "Julie Caron" } }),
    right({ id: "no", effect: "deny", valid_until: NOW + 60 }),
  ];
  const ids = (filter, search = "") => shownRights(all, filter, search, NOW).map((r) => r.id);
  assert.deepEqual(ids("all"), ["r", "soon", "julie", "no"]);
  assert.deepEqual(ids("soon"), ["soon"]);
  assert.deepEqual(ids("single"), ["julie"]);
  assert.deepEqual(ids("unused"), ["julie"]);
  assert.deepEqual(ids("all", "EQUIPE  base"), ["r", "soon", "no"]);
  assert.deepEqual(ids("all", "caron srv-db01"), ["julie"]);
  assert.deepEqual(ids("all", "nobody"), []);
  assert.equal(endsSoon(right(), NOW), false);
});

test("the functions follow the way in", () => {
  assert.deepEqual(mainToggles(["ssh"]).map((m) => m.word), ["files"]);
  assert.deepEqual(mainToggles(["web"]).map((m) => m.word), ["write", "clipboard", "files"]);
  const rdp = mainToggles(["rdp"]).find((m) => m.word === "files");
  const held = toggled([], rdp.functions, true);
  assert.ok(holds(held, ["drive-redirection", "transfer"]));
  // The drives alone would be refused.
  assert.deepEqual(toggled(held, ["transfer"], false), []);
  // The clipboard means nothing in a terminal.
  assert.deepEqual(meaningful(["clipboard-to-target", "transfer"], ["ssh"]), ["transfer"]);
  assert.deepEqual(meaningful(["x11-forwarding"], ["rdp"]), []);
});

test("the ways to a destination", () => {
  assert.deepEqual(ways(["ssh"]), ["ssh"]);
  assert.deepEqual(ways(["rdp", "ssh"]), ["ssh", "rdp", "ssh+rdp"]);
  // What the right holds now stays possible.
  assert.deepEqual(ways(["ssh"], ["ssh", "vnc"]), ["ssh", "ssh+vnc"]);
  assert.deepEqual(ways([]), []);
  assert.deepEqual(protocolsOf("ssh+rdp"), ["ssh", "rdp"]);
  assert.deepEqual(protocolsOf(""), []);
});

test("the address of the pages", () => {
  assert.deepEqual(pageOf(""), { kind: "list" });
  assert.deepEqual(pageOf("new"), { kind: "new" });
  assert.deepEqual(pageOf("new:group:g"), { kind: "new", subject: { kind: "group", id: "g" } });
  assert.deepEqual(pageOf("new:user:u:srv"), { kind: "new", subject: { kind: "user", id: "u" }, resource: "srv" });
  assert.deepEqual(pageOf("edit:r"), { kind: "edit", id: "r" });
  assert.deepEqual(pageOf("edit:"), { kind: "list" });
  assert.deepEqual(pageOf("check:u:srv"), { kind: "check", user: "u", resource: "srv" });
  assert.deepEqual(pageOf("other"), { kind: "list" });
});

test("the hours, read and written", () => {
  assert.deepEqual(rangeOf("mon-fri/08:00-18:00"), {
    days: ["mon", "tue", "wed", "thu", "fri"],
    from: "08:00",
    to: "18:00",
  });
  assert.deepEqual(rangeOf("sat-mon,wed/00:00-24:00").days, ["mon", "wed", "sat", "sun"]);
  assert.equal(rangeOf("*/08:00-18:00").days.length, 7);
  assert.equal(rangeOf("nothing"), null);
  assert.equal(rangeOf("xxx/08:00-18:00"), null);
  assert.deepEqual(windowOf(["fri", "mon", "tue", "wed", "thu"], "08:00", "19:00"), {
    name: "mon-fri-0800-1900",
    slot: "mon-fri/08:00-19:00",
  });
  const apart = windowOf(["wed", "mon"], "08:30", "12:00");
  assert.equal(apart.name, "mon.wed-0830-1200");
  assert.deepEqual(rangeOf(apart.slot).days, ["mon", "wed"]);
});

test("the last day of a right is whole", () => {
  assert.equal(dateField(endOfDay("2027-03-31")), "2027-03-31");
  assert.equal(dateField(endOfDay("2027-03-31") + 1), "2027-04-01");
});

test("the best answer is told first", () => {
  const a = (verdict) => ({ account: "a", protocol: "ssh", verdict });
  assert.equal(best([]), null);
  assert.equal(best([a("none"), a("denied"), a("on_request"), a("outside_window")]).verdict, "on_request");
  assert.equal(best([a("none"), a("denied")]).verdict, "denied");
});
