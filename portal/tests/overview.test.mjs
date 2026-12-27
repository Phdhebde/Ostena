// The home page of the administration (ADR-0055): the first steps, and
// what asks for someone.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { sheetCommandOf } from "../src/destinations.ts";
import { stepsOf, tasksOf } from "../src/overview.ts";

const NOW = 1_798_300_000;
const DAY = 86_400;
const nothing = { gateways: null, destinations: null, people: null, gives: true, rights: null, vault: null, reviews: null, suspended: null };
const link = { transport: "quic", rtt_ms: 1, channels: 0 };
const machine = (over) => ({ id: "m", enrolled_at: 1, version: "1.0", link, ...over });
const group = (name, machines, destinations = 1) => ({ id: name, name, ssh_names: [], allow: [], deny: [], destinations, machines });
const destination = (name, over) => ({ id: name, name, settings: { host: "h", port: 22, group: "paris" }, accounts: [{ name: "root", custody: "local" }], ...over });
const person = (name, over) => ({ id: name, name, display_name: name, state: "active", administration: [{ role: "admin" }, { role: "policy" }, { role: "audit" }], groups: [], destinations: 0, ready: true, ...over });
const none = { total: 0, first: [] };
const machines = (total, over) => ({ total, bare: none, vault: none, ...over });
const persons = (total, over) => ({ total, expired: none, roles: [person("root")], ...over });
const held = (total, soon = none) => ({ total, soon });
const kinds = (known) => tasksOf({ ...nothing, ...known }, NOW).map((x) => [x.kind, x.count, x.href]);

test("the first steps, until each was taken once", () => {
  const known = { ...nothing, gateways: { version: "1.0", groups: [group("paris", [])] }, destinations: machines(0), people: persons(1), rights: held(0) };
  assert.deepEqual(stepsOf(known).map((s) => [s.step, s.done]), [["gateway", false], ["destination", false], ["person", false], ["right", false]]);
  const all = {
    ...known,
    gateways: { version: "1.0", groups: [group("paris", [machine()])] },
    destinations: machines(20_000),
    people: persons(2),
    rights: held(1),
  };
  assert.deepEqual(stepsOf(all), []);
  // What the person may not see is not a step.
  assert.deepEqual(stepsOf({ ...known, rights: null }).map((s) => s.step), ["gateway", "destination", "person"]);
  assert.deepEqual(stepsOf(nothing), []);
});

test("a gateway that needs someone", () => {
  const groups = [
    group("up", [machine()]),
    group("down", [machine({ link: undefined })]),
    group("part", [machine(), machine({ link: undefined })]),
    group("empty", []),
    group("prepared", [], 0),
    group("old", [machine({ version: "0.9" })]),
  ];
  assert.deepEqual(kinds({ gateways: { version: "1.0", groups } }), [
    ["gatewayDown", 1, "#gateways/down"],
    ["gatewayEmpty", 1, "#gateways/empty"],
    ["gatewayPart", 1, "#gateways/part"],
    ["gatewayOld", 1, "#gateways/old"],
  ]);
  const two = [group("a", [machine({ link: undefined })]), group("b", [machine({ link: undefined })])];
  assert.deepEqual(kinds({ gateways: { version: "1.0", groups: two } }), [["gatewayDown", 2, "#gateways"]]);
});

test("destinations, vault, people, rights", () => {
  const a = destination("a");
  const b = destination("b");
  const bare = (total, ...first) => ({ destinations: machines(9, { bare: { total, first } }) });
  assert.deepEqual(kinds(bare(1, a)), [["destinationNoAccount", 1, "#admin/a"]]);
  assert.deepEqual(kinds(bare(40, a, b)), [["destinationNoAccount", 40, "#admin/bare"]]);
  const vault = { configured: true, accounts: [], truncated: false };
  const kept = machines(9, { vault: { total: 1, first: [b] } });
  assert.deepEqual(kinds({ destinations: kept, vault: { ...vault, configured: false } }), [["vaultMissing", 1, "#admin/b"]]);
  assert.deepEqual(kinds({ destinations: kept, vault }), []);
  assert.deepEqual(kinds({ vault: { ...vault, unavailable: "VLT-E001" } }), [["vaultDown", 1, "#vault"]]);
  const absent = { resource: "a", account: "x", state: { status: "absent", certificate: false, rotation: false, failures: 0 } };
  assert.deepEqual(kinds({ vault: { ...vault, accounts: [absent] } }), [["vaultAccounts", 1, "#vault"]]);

  const late = { total: 1, first: [person("late", { ready: false })] };
  assert.deepEqual(kinds({ people: persons(4, { expired: late }) }), [["invitationOver", 1, "#people/late"]]);
  assert.deepEqual(kinds({ people: persons(4, { expired: { ...late, total: 12 } }) }), [["invitationOver", 12, "#people/expired"]]);
  const alone = persons(1, { roles: [person("root", { administration: [{ role: "admin" }] })] });
  assert.deepEqual(kinds({ people: alone }).map((k) => k[0]), ["noPolicy", "noAudit"]);

  const soon = { total: 467, first: [{ subject: { display_name: "Alice" } }] };
  assert.deepEqual(kinds({ rights: held(10_000, soon) }), [["rightEnding", 467, "#rights/soon"]]);
  assert.deepEqual(kinds({ suspended: { suspended: [], suspended_total: 4, dormant: [], dormant_total: 0 } }), [["suspended", 4, "#suspended"]]);
  const review = { state: "open", undecided: 3, deadline_at: NOW + DAY, account_group: null, user_group: null };
  assert.deepEqual(tasksOf({ ...nothing, reviews: [review, { ...review, undecided: 0 }] }, NOW)[0].names, []);
});

test("every task has its texts", () => {
  const source = readFileSync(new URL("../src/overview.ts", import.meta.url), "utf8");
  const named = [...source.matchAll(/(?:add\(\s*|some\(\s*|kind: |"accesses.give", |"journal.read", )"(\w+)"/g)].map((m) => m[1]).filter((k) => !["gateway", "destination", "person", "right"].includes(k));
  assert.ok(named.length >= 13, String(named));
  for (const file of ["admin.fr.ts", "admin.en.ts"]) {
    const texts = readFileSync(new URL(`../src/locales/${file}`, import.meta.url), "utf8");
    for (const kind of named) {
      for (const end of ["one", "other", "why"]) {
        assert.ok(texts.includes(`"overview.${kind}.${end}"`), `${file} ${kind}.${end}`);
      }
    }
  }
});

test("the command of the vault leaves what proves the machine to its administrator", () => {
  const d = destination("srv", { id: "RES" });
  const ssh = sheetCommandOf(d, "root", "GRP");
  assert.match(ssh, /secret put --type ssh-certificate \\\n {2}--resource RES \\\n {2}--group GRP \\\n {2}--account 'root'/);
  const rdp = sheetCommandOf({ ...d, settings: { ...d.settings, rdp: {} } }, "CORP\\svc", "GRP");
  assert.match(rdp, /secret put \\\n/);
  assert.match(rdp, /--account 'CORP\\svc'/);
  assert.doesNotMatch(rdp + ssh, /--destination 'h/);
  assert.equal(sheetCommandOf(d, "a'b", "GRP"), null);
});
