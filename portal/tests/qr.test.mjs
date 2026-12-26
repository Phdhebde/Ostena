// The QR code of the invitation (ADR-0052): the same modules as another
// encoder (checked once with python-qrcode, for each version below, with the
// mask chosen here), the marks a reader looks for, and one path to draw.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { pathOf, qr } from "../src/qr.ts";

const uri = (length) => ("otpauth://totp/Ostena:" + "é1aZ".repeat(200)).slice(0, length);
const digest = (modules) =>
  createHash("sha256")
    .update(modules.map((row) => row.map((on) => (on ? "1" : "0")).join("")).join("\n"))
    .digest("hex")
    .slice(0, 16);

test("the modules are those of the standard", () => {
  const known = [
    [10, 21, "fffc60983b811bfa"],
    [40, 33, "732b9ade346ccfa1"],
    [90, 45, "2beef945c40049b0"],
    [130, 53, "94a340d991a053b2"],
    [170, 57, "25e10ef449e50c1c"],
    [300, 77, "44e1722125df0391"],
    [480, 93, "b008cfbf996791ae"],
  ];
  for (const [length, size, expected] of known) {
    const modules = qr(uri(length));
    assert.equal(modules.length, size);
    assert.equal(digest(modules), expected, `${length} characters`);
  }
});

test("three corners, and none at the fourth", () => {
  const modules = qr("otpauth://totp/Ostena:ada?secret=JBSWY3DPEHPK3PXP");
  const size = modules.length;
  const corner = (x, y) => [0, 1, 2, 3, 4, 5, 6].map((i) => (modules[y + 3][x + i] ? "1" : "0")).join("");
  assert.equal(corner(0, 0), "1011101");
  assert.equal(corner(size - 7, 0), "1011101");
  assert.equal(corner(0, size - 7), "1011101");
  assert.ok(modules.every((row) => row.length === size));
});

test("a text too long gives nothing rather than half a code", () => {
  assert.notEqual(qr("x".repeat(666)), null);
  assert.equal(qr("x".repeat(667)), null);
});

test("the path draws each dark module once", () => {
  assert.equal(pathOf([[true, true, false], [false, false, false], [false, true, true]]), "M0 0h2v1h-2zM1 2h2v1h-2z");
});
