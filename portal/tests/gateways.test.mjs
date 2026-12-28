// The pages of the gateways (ADR-0053): the command of a new machine, the
// networks as people type them.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  allowOf,
  certified,
  commandOf,
  denyOf,
  emptyLine,
  EXPLAINED,
  hostOf,
  isWide,
  itemsOf,
  lineOf,
  nameOf,
  noteOf,
  reachOf,
  refreshOf,
  updatesOf,
} from "../src/gateways.ts";
import { adminEn as en } from "../src/locales/admin.en.ts";
import { adminFr as fr } from "../src/locales/admin.fr.ts";

const setup = { version: "1.2.3", root_fingerprint: "ab".repeat(32) };
const joining = {
  os: "linux",
  group: "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6",
  host: "ostena.example.com",
  corePort: 8443,
  enrollmentPort: 9444,
  serve: ["web", "ssh", "rdp"],
  reach: ["10.0.0.0/8", "fc00::/7"],
  ownHost: false,
};

test("the Linux command is one command, without the token", () => {
  const command = commandOf(joining, setup);
  assert.ok(command.startsWith("sudo apt install ./ostena_1.2.3_amd64.deb ./ostena-agent_1.2.3_amd64.deb && \\\n"));
  assert.ok(command.includes("--core-address ostena.example.com:8443 --enrollment-address ostena.example.com:9444"));
  assert.ok(command.includes("--reach 10.0.0.0/8,fc00::/7 "));
  // RDP is not for Linux.
  assert.ok(command.includes("--serve ssh,web "));
  assert.ok(command.endsWith("--token-file jeton.txt && shred -u jeton.txt"));
  assert.ok(command.split("\n").slice(0, -1).every((l) => l.endsWith(" \\")));
});

test("the Windows command holds on one line, its list quoted for PowerShell", () => {
  const command = commandOf({ ...joining, os: "windows" }, setup);
  assert.ok(command.startsWith("msiexec /i C:\\ostena-install\\ostena-agent-1.2.3-x64.msi /qn "));
  assert.ok(command.includes(' SERVE="rdp,ssh,web" '));
  assert.ok(!command.includes("\n") && command.includes("ENROLLTOKENFILE=C:\\ostena-install\\jeton.txt"));
  assert.ok(!commandOf({ ...joining, os: "windows", serve: [] }, setup).includes("SERVE"));
});

test("the machine itself is a destination only when asked", () => {
  for (const os of ["linux", "windows"]) {
    assert.ok(!/own-?host/i.test(commandOf({ ...joining, os }, setup)));
  }
  assert.ok(commandOf({ ...joining, ownHost: true }, setup).includes("  --own-host yes \\\n"));
  assert.ok(commandOf({ ...joining, os: "windows", ownHost: true }, setup).includes(" OWNHOST=yes "));
});

test("an address never adds to the command", () => {
  for (const host of ["", "a b", "a;reboot", "$(id)", "a\nb", "a&b"]) {
    assert.equal(commandOf({ ...joining, host }, setup), null);
  }
  assert.equal(commandOf({ ...joining, reach: ["10.0.0.0/8 $(id)"] }, setup), null);
});

test("the ceiling of a machine: private networks, or those of today", () => {
  const networks = ["10.1.0.0/24", "203.0.113.0/24"];
  assert.deepEqual(reachOf(networks, true), networks);
  const wide = reachOf(networks, false);
  assert.ok(wide.includes("10.0.0.0/8") && wide.includes("203.0.113.0/24") && !wide.includes("10.1.0.0/24"));
});

test("the name of Ostena is one its certificate has", () => {
  assert.equal(hostOf(["localhost", "a.example", "b.example"], "b.example"), "b.example");
  assert.equal(hostOf(["localhost", "a.example"], "10.0.0.1"), "a.example");
  assert.equal(hostOf([], "a.example"), "a.example");
  assert.equal(hostOf(["localhost", "*.apps.example"], "127.0.0.1"), "127.0.0.1");
  assert.equal(hostOf(["core", "localhost", "a.localhost"], "a.localhost"), "localhost");
  assert.ok(certified(["*.example"], "a.example") && !certified(["*.example"], "b.a.example"));
  assert.ok(!certified(["a.example"], "b.example") && !certified(["a"], ""));
  assert.equal(certified(["a.example"], "10.0.0.1"), null);
});

test("networks as people type them", () => {
  assert.deepEqual(itemsOf(" 10.1.0.0/24, 10.2.0.0/24;10.3.0.9\n"), ["10.1.0.0/24", "10.2.0.0/24", "10.3.0.9"]);
  assert.ok(isWide("10.0.0.0/8") && isWide("0.0.0.0/0") && isWide("2001:db8::/32"));
  assert.ok(!isWide("10.0.0.0/16") && !isWide("10.0.0.1") && !isWide("2001:db8::/48") && !isWide("10.0.0.0/"));
  const rule = { label: "Serveurs", networks: ["10.1.0.0/24", "10.2.0.0/24"], ports: ["22", "8000-8100"] };
  assert.deepEqual(allowOf([lineOf(rule), emptyLine("22")]), [rule]);
  assert.deepEqual(denyOf([lineOf({ networks: ["10.1.0.9"] })]), [{ networks: ["10.1.0.9"] }]);
});

test("the technical name of what is typed", () => {
  assert.equal(nameOf("Salle Été 2"), "salle-ete-2");
  assert.equal(nameOf(" -- "), "");
  assert.equal(nameOf("a".repeat(90)).length, 63);
});

const machine = (update, link = { transport: "quic", rtt_ms: 1, channels: 1 }) => ({
  id: "m",
  enrolled_at: 1,
  ...(link === null ? {} : { link }),
  update: { readiness: "ready", sessions: 0, ...update },
});
const order = (state, more = {}) => ({ version: "1.1.0", state, when_idle: true, ordered_at: 1, ...more });

test("what a machine says of its update", () => {
  const key = (m) => noteOf(m)?.key;
  assert.equal(key(machine({})), "updates.ready");
  assert.equal(key(machine({ readiness: "no_release" })), undefined);
  assert.equal(key(machine({ order: order("waiting") })), "updates.waits");
  assert.equal(key(machine({ sessions: 2, order: order("waiting") })), "updates.waitsIdle");
  assert.equal(key(machine({ sessions: 2, order: order("waiting", { when_idle: false }) })), "updates.waits");
  assert.equal(key(machine({ sessions: 2, order: order("waiting") }, null)), "updates.waitsLink");
  assert.deepEqual(noteOf(machine({ order: order("failed", { code: "AGU-E010" }) })), {
    key: "updates.failed",
    tone: "bad",
    code: "AGU-E010",
  });
  // Stopped by the failure of another; withdrawn by someone, it is as before.
  assert.equal(key(machine({ order: order("cancelled", { code: "AGU-E010" }) })), "updates.stopped");
  assert.equal(key(machine({ order: order("cancelled") })), "updates.ready");
  assert.equal(key(machine({ readiness: "current", order: order("done") })), "updates.current");
  assert.equal(noteOf(machine({ readiness: "refused", code: "AGU-E001" })).code, "AGU-E001");
});

test("the machines to update are those that can be, once", () => {
  const groups = [
    { machines: [machine({}), machine({ order: order("waiting") }), machine({ order: order("sent") })] },
    { machines: [machine({ order: order("failed") }), machine({ readiness: "current" }), machine({ readiness: "too_old" })] },
  ];
  const stand = updatesOf(groups);
  assert.equal(stand.updatable.length, 2);
  assert.equal(stand.underWay.length, 2);
  assert.equal(stand.waiting.length, 1);
  assert.deepEqual([stand.current, stand.blocked], [1, 1]);
  assert.equal(refreshOf(groups), 3_000);
  assert.equal(refreshOf([groups[1]]), 10_000);
});

test("every failure told to people has its sentence", () => {
  for (const code of EXPLAINED) {
    assert.ok(fr[`updates.${code}`] && en[`updates.${code}`], code);
  }
});
