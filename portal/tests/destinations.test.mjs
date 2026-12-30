// The pages of the destinations (ADR-0054): what is typed and what the core
// stores, what the gateways are asked, the CSV files as people write them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { draftOf, emptyDraft, originOf, pinOf, placeOf, readable, settingsOf, trialsOf, trust } from "../src/destinations.ts";
import { MAX_LINES, cellsOf, linesOf, readImport, templateOf, textOf, unknownOf } from "../src/destinations-import.ts";

const PIN = "ab".repeat(32);
const KEY = "ecdsa-sha2-nistp256 AAAA";

const everything = {
  display_name: "Compta",
  host: "10.0.0.12",
  port: 2222,
  group: "paris",
  ssh_host_key: KEY,
  rdp: { port: 3390, target_name: "srv.example.com", certificate_sha256: PIN, mode: "delegation" },
  vnc: { port: 5901, security: "legacy", target_name: null, certificate_sha256: null, legacy: ["ard", "plain"], credentials: "account" },
  web: {
    origins: ["https://10.0.0.13", "https://api.example.com:8443"],
    spki_sha256: [PIN, PIN],
    mode: "proxy",
    tls12: true,
    paths: ["/ui"],
    auth: { kind: "form", path: "/in", username_field: "u", password_field: "p", hidden_fields: true },
  },
  remote_app: { program: "||compta", arguments: "/a b" },
  target_ends_sessions: true,
  time_zone: "Europe/Paris",
};

test("a destination opened then saved is the same", () => {
  assert.deepEqual(settingsOf(draftOf(everything)), everything);
  for (const kept of ["ssh_host_key", "rdp", "vnc", "web"]) {
    const one = { host: "10.0.0.13", port: 22, group: "paris", [kept]: everything[kept] };
    assert.deepEqual(settingsOf(draftOf(one)), one);
  }
  const header = { ...everything.web, auth: { kind: "header", name: "X-Key", prefix: "" } };
  assert.deepEqual(settingsOf(draftOf({ ...everything, web: header })).web, header);
});

test("Entra ID leaves Windows end its sessions, the isolated browser holds no secret", () => {
  const d = emptyDraft("paris");
  d.serves = ["rdp", "web"];
  d.rdp.mode = "entra";
  d.web.mode = "isolated";
  d.web.auth = "basic";
  d.web.origins = "a.example";
  const s = settingsOf(d);
  assert.equal(s.target_ends_sessions, true);
  assert.deepEqual(s.web.auth, { kind: "none" });
  assert.equal(s.ssh_host_key, undefined);
});

test("addresses and fingerprints are read as people paste them", () => {
  assert.equal(originOf("Console.example.com:8443/login?x=1"), "https://console.example.com:8443");
  assert.equal(originOf("http://a.example/"), "http://a.example");
  assert.deepEqual(placeOf("https://10.0.0.13"), { host: "10.0.0.13", port: 443 });
  assert.deepEqual(placeOf("https://[fd00::1]:8443"), { host: "fd00::1", port: 8443 });
  assert.equal(pinOf("SHA256:AB:CD ef"), "abcdef");
  assert.equal(readable(PIN).split(" ").length, 16);
  assert.equal(readable("SHA256:abc"), "SHA256:abc");
});

test("each access is tried on its own, with what is expected of it", () => {
  const trials = trialsOf(draftOf(everything), "root");
  assert.deepEqual(trials.map(({ asked }) => [asked.protocol, asked.host, asked.port]), [
    ["ssh", "10.0.0.12", 2222],
    ["rdp", "10.0.0.12", 3390],
    ["vnc", "10.0.0.12", 5901],
    ["web", "10.0.0.13", 443],
    ["web", "api.example.com", 8443],
  ]);
  assert.deepEqual(trials[0].asked, { group: "paris", protocol: "ssh", host: "10.0.0.12", port: 2222, expected: KEY, account: "root" });
  assert.equal(trials[1].asked.tls_name, "srv.example.com");
  assert.equal(trials[2].asked.vencrypt, undefined);
  assert.equal(trials[4].asked.tls12, true);
  // Without the key of the target, no account is tried: it would be handed
  // to anyone.
  const d = emptyDraft("paris");
  d.host = "10.0.0.1";
  assert.deepEqual(trialsOf(d, "root")[0].asked, { group: "paris", protocol: "ssh", host: "10.0.0.1", port: 22 });
});

test("what is accepted goes to its own place", () => {
  const d = draftOf({ ...everything, web: { ...everything.web, spki_sha256: [] } });
  const trials = trialsOf(d);
  trust(d, trials[0], "ecdsa-sha2-nistp256 BBBB");
  trust(d, trials[1], "cd".repeat(32));
  trust(d, trials[3], PIN);
  assert.equal(d.ssh.key, "ecdsa-sha2-nistp256 BBBB");
  assert.equal(d.rdp.pin, "cd".repeat(32));
  trust(d, trials[4], "ef".repeat(32));
  assert.deepEqual(settingsOf(d).web.spki_sha256, [PIN, "ef".repeat(32)]);
});

test("a CSV text, its quotes and its separators", () => {
  assert.deepEqual(cellsOf('\uFEFFa;b\r\n"x;""y""\nz"; 2 \r\n\r\n;\r\nlast;3'), [
    { line: 1, cells: ["a", "b"] },
    { line: 2, cells: ['x;"y"\nz', "2"] },
    { line: 6, cells: ["last", "3"] },
  ]);
  assert.deepEqual(cellsOf("a,b\n1,2").at(1).cells, ["1", "2"]);
  assert.deepEqual(cellsOf("a\tb\n1\t2").at(1).cells, ["1", "2"]);
  assert.deepEqual(cellsOf(""), []);
});

test("the template reads back, whole", () => {
  for (const lang of ["fr", "en"]) {
    const read = readImport(templateOf(lang, "paris"), ["paris", "lyon"], []);
    assert.deepEqual(read.ignored, []);
    assert.deepEqual(read.lines.map((l) => [l.name, l.problem, l.draft.serves.join()]), [
      ["srv-web-01", null, "ssh"],
      ["srv-compta", null, "rdp"],
      ["baie-4", null, "web"],
    ]);
    assert.deepEqual(read.lines[0].accounts, ["deploy", "root"]);
    assert.equal(settingsOf(read.lines[2].draft).host, "10.0.0.13");
    assert.deepEqual(read.lines.map((l) => unknownOf(settingsOf(l.draft))), [["ssh"], ["rdp"], ["web"]]);
  }
});

test("each line tells what to correct", () => {
  const text = [
    "Nom;Adresse;Passerelle;Protocoles;Comptes;Couleur",
    "Serveur Été;10.0.0.1;;ssh:2222 vnc;CORP\\admin local|root;bleu",
    ";10.0.0.2",
    "serveur-ete;10.0.0.3",
    "ancien;10.0.0.4",
    "a;;paris",
    "b;10.0.0.5;lyon",
    "c;10.0.0.6;;telnet",
    "d;10.0.0.7;;ssh:0",
    "e;;;web",
    "f;1;;;;;reste",
    "???;10.0.0.8",
  ].join("\n");
  const { lines, ignored } = readImport(text, ["paris"], ["ancien"]);
  assert.deepEqual(ignored, ["Couleur"]);
  assert.deepEqual(lines.map((l) => l.problem), [
    null,
    "noName",
    "twice",
    "taken",
    "noHost",
    "gateway",
    "protocol",
    "protocol",
    "noUrl",
    "tooWide",
    "badName",
  ]);
  const [first] = lines;
  assert.deepEqual([first.name, first.draft.label, first.draft.group, first.draft.ssh.port], ["serveur-ete", "Serveur Été", "paris", 2222]);
  assert.deepEqual(first.accounts, ["CORP\\admin local", "root"]);
});

test("a file that is not a list, or too long a one", () => {
  assert.equal(readImport("bonjour", [], []).empty, true);
  assert.equal(readImport("Nom;Adresse", [], []).empty, true);
  const long = readImport(["name", ...Array.from({ length: MAX_LINES + 1 }, (_, i) => `n${i}`)].join("\n"), ["g"], []);
  assert.equal(long.lines.length, MAX_LINES);
  assert.equal(long.cut, true);
  assert.equal(textOf(Uint8Array.of(0xe9).buffer), "é");
});

test("the machines of a directory become destinations to create", () => {
  const machine = (name, kind, host = `${name.toLowerCase()}.example.com`) => ({ name, host, kind, place: "" });
  const lines = linesOf(
    [machine("SRV-01", "server"), machine("lin01", "other"), machine("old", "workstation"), machine("srv 01", "server", "b.example.com"), machine("***", "other", "c.example.com")],
    "paris",
    "admin@example.com, admin@example.com; Local Admin",
    ["old"],
  );
  assert.deepEqual(lines.map((l) => [l.name, l.problem]), [["srv-01", null], ["lin01", null], ["old", "taken"], ["srv-01", "twice"], ["", "badName"]]);
  const [windows, linux] = lines.map((l) => settingsOf(l.draft));
  assert.equal(windows.display_name, "SRV-01");
  assert.equal(windows.host, "srv-01.example.com");
  assert.equal(windows.rdp.target_name, "srv-01.example.com");
  assert.equal(windows.ssh_host_key, undefined);
  assert.equal(linux.rdp, undefined);
  // Its key is still to read.
  assert.deepEqual(unknownOf(linux), ["ssh"]);
  assert.deepEqual(lines[0].accounts, ["admin@example.com", "Local Admin"]);
});
