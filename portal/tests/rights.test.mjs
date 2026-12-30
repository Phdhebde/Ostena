// The pages of the rights (ADR-0052, section 5): what is shown, the
// functions put in and taken out, the hours, the address.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  LEVELS,
  best,
  chosenPeople,
  choosePeople,
  dateField,
  endOfDay,
  endsSoon,
  functionsOf,
  holds,
  inPlace,
  levelOf,
  levelsFor,
  mainToggles,
  mapOf,
  meaningful,
  networkOf,
  pageOf,
  protocolsOf,
  rangeOf,
  subjectsOf,
  toggled,
  windowOf,
  withEnd,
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

test("an access that ends soon", () => {
  assert.equal(endsSoon(right(), NOW), false);
  assert.equal(endsSoon(right({ valid_until: NOW + 14 * 86_400 }), NOW), true);
  assert.equal(endsSoon(right({ valid_until: NOW + 15 * 86_400 }), NOW), false);
  assert.equal(endsSoon(right({ effect: "deny", valid_until: NOW + 60 }), NOW), false);
});

test("a network is typed as people write it", () => {
  const read = (text) => networkOf("Siège de Lyon", text);
  assert.equal(read("").name, "siege-de-lyon");
  assert.equal(networkOf(" ._É!", "").name, "e");
  // Bits after the length, an address alone, twice the same.
  assert.deepEqual(read("10.2.3.4/16, 10.2.0.0/16\n192.0.2.7 10.129.1.1/9 1.2.3.4/0 10.0.0.7/30").prefixes, [
    "10.2.0.0/16",
    "192.0.2.7/32",
    "10.128.0.0/9",
    "0.0.0.0/0",
    "10.0.0.4/30",
  ]);
  assert.deepEqual(read("2001:DB8::/32 ::1").prefixes, ["2001:db8::/32", "::1/128"]);
  assert.deepEqual(read("10.2.0/16 siege 256.0.0.1 10.0.0.0/33 ::/129").wrong, [
    "10.2.0/16",
    "siege",
    "256.0.0.1",
    "10.0.0.0/33",
    "::/129",
  ]);
});

test("another end keeps the hours and the network", () => {
  const kept = withEnd(right({ schedule: "nuit", network: "siege" }), NOW);
  assert.deepEqual([kept.schedule, kept.network, kept.replaces], ["nuit", "siege", "r"]);
});

test("the functions follow the way in", () => {
  assert.deepEqual(mainToggles(["ssh"]).map((m) => m.word), ["files"]);
  assert.deepEqual(mainToggles(["web"]).map((m) => m.word), ["write", "clipboard", "files"]);
  const rdp = mainToggles(["rdp"]).find((m) => m.word === "files");
  const held = toggled([], rdp.functions, true);
  assert.ok(holds(held, ["drive-redirection", "transfer"]));
  // The drives alone would be refused.
  assert.deepEqual(toggled([], ["drive-redirection"], true), ["drive-redirection", "transfer"]);
  assert.deepEqual(toggled(held, ["transfer"], false), []);
  // The clipboard means nothing in a terminal.
  assert.deepEqual(meaningful(["clipboard-to-target", "transfer"], ["ssh"]), ["transfer"]);
  assert.deepEqual(meaningful(["x11-forwarding"], ["rdp"]), []);
});

test("the ways of an address", () => {
  assert.deepEqual(protocolsOf("ssh+rdp"), ["ssh", "rdp"]);
  assert.deepEqual(protocolsOf("telnet"), []);
});

test("a level in one word", () => {
  // Copying means nothing in a terminal: one level less.
  assert.equal(levelsFor(["ssh"]).includes("usual"), false);
  assert.deepEqual(levelsFor(["rdp"]).slice(0, 2), ["least", "usual"]);
  for (const protocols of [["ssh"], ["rdp"], ["vnc"], ["web"], ["ssh", "rdp", "vnc", "web"]]) {
    for (const level of levelsFor(protocols)) {
      assert.equal(levelOf(functionsOf(level), protocols), level);
    }
  }
  assert.equal(levelOf(["clipboard-to-target"], ["rdp"]), undefined);
  // Each level holds the one before.
  LEVELS.slice(1).forEach((level, i) => assert.ok(holds(functionsOf(level), functionsOf(LEVELS[i]))));
});

test("a right already in place is found, whatever its terms", () => {
  const all = [right({ id: "no", effect: "deny" }), right({ id: "yes", valid_until: NOW })];
  const wanted = { user_group: "g", account: "a", protocols: ["ssh"], effect: "allow" };
  assert.equal(inPlace(all, wanted)?.id, "yes");
  assert.equal(inPlace(all, { ...wanted, account: "b" }), undefined);
  assert.equal(inPlace(all, { ...wanted, user_group: undefined, user: "g2" }), undefined);
});

test("another end changes nothing else", () => {
  const old = right({ functions: ["transfer"], schedule: "bureau", max_session_secs: 3_600, valid_until: NOW });
  assert.deepEqual(withEnd(old, NOW + 60), {
    user_group: "g",
    account: "a",
    protocols: ["ssh"],
    effect: "allow",
    functions: ["transfer"],
    schedule: "bureau",
    valid_until: NOW + 60,
    max_session_secs: 3_600,
    replaces: "r",
  });
  assert.equal("valid_until" in withEnd(old, undefined), false);
  assert.equal("functions" in withEnd(right({ effect: "deny" }), NOW), false);
});

test("the map: who, where, and the lines between", () => {
  const to = (id) => ({ kind: "account", id, name: id, display_name: id, account: "root" });
  const by = (id) => ({ kind: "user", id, name: id, display_name: id });
  const all = [
    right({ id: "1", subject: by("ana"), target: to("alone") }),
    right({ id: "2", subject: by("ana"), target: to("shared"), on_request: true }),
    right({ id: "3", subject: by("bo"), target: to("shared"), effect: "deny" }),
    right({ id: "4", subject: by("cy"), target: to("unseen") }),
  ];
  assert.deepEqual(subjectsOf(all).map((s) => s.id), ["ana", "bo", "cy"]);
  const shown = subjectsOf(all).slice(0, 2);
  const whole = mapOf(all, shown, 8);
  assert.deepEqual(whole.targets.map((x) => x.id), ["alone", "shared"]);
  assert.deepEqual(whole.links, [
    { from: 0, to: 0, effect: "allow", partial: false },
    { from: 0, to: 1, effect: "allow", partial: true },
    { from: 1, to: 1, effect: "deny", partial: false },
  ]);
  // The most shared stay when there is no room.
  const short = mapOf(all, shown, 1);
  assert.deepEqual(short.targets.map((x) => x.id), ["shared"]);
  assert.equal(short.others, 1);
});

test("those chosen on another page are taken once", () => {
  const alice = { id: "a", name: "Alice", hint: "alice", icon: null };
  choosePeople([alice]);
  assert.deepEqual(chosenPeople(), [alice]);
  assert.deepEqual(chosenPeople(), []);
});

test("the address of the pages", () => {
  assert.deepEqual(pageOf(""), { kind: "list" });
  assert.deepEqual(pageOf("soon"), { kind: "list", filter: "soon" });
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
