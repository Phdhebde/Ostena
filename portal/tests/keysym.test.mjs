// The keys of a VNC session (RFC 6143, § 7.5.4): keysyms from
// KeyboardEvent. Node's own test runner (type stripping), no dependency.
import { test } from "node:test";
import assert from "node:assert/strict";
import { HeldKeys, keysym } from "../src/vnc/keysym.ts";

test("printable characters are their keysym", () => {
  assert.equal(keysym("a", "KeyA"), 0x61);
  assert.equal(keysym("A", "KeyA"), 0x41);
  assert.equal(keysym("é", "Digit2"), 0xe9);
  assert.equal(keysym(" ", "Space"), 0x20);
  assert.equal(keysym("€", "KeyE"), 0x010020ac);
});

test("named keys, function keys and modifiers by position", () => {
  assert.equal(keysym("Enter", "Enter"), 0xff0d);
  assert.equal(keysym("Escape", "Escape"), 0xff1b);
  assert.equal(keysym("ArrowLeft", "ArrowLeft"), 0xff51);
  assert.equal(keysym("F1", "F1"), 0xffbe);
  assert.equal(keysym("F12", "F12"), 0xffc9);
  assert.equal(keysym("Shift", "ShiftRight"), 0xffe2);
  assert.equal(keysym("Control", "ControlLeft"), 0xffe3);
  assert.equal(keysym("AltGraph", "AltRight"), 0xfe03);
  assert.equal(keysym("Alt", "AltRight"), 0xffea);
});

test("keys without a keysym send nothing", () => {
  assert.equal(keysym("Dead", "BracketLeft"), undefined);
  assert.equal(keysym("Unidentified", ""), undefined);
  assert.equal(keysym("\u0007", "KeyG"), undefined);
});

test("the release sends the keysym of the press", () => {
  const held = new HeldKeys();
  assert.equal(held.event("keydown", "Shift", "ShiftLeft"), 0xffe1);
  assert.equal(held.event("keydown", "A", "KeyA"), 0x41);
  assert.equal(held.event("keyup", "Shift", "ShiftLeft"), 0xffe1);
  // Shift released first: the key now reads "a", the release is still A.
  assert.equal(held.event("keyup", "a", "KeyA"), 0x41);
  assert.equal(held.event("keyup", "a", "KeyA"), undefined);
  held.event("keydown", "b", "KeyB");
  assert.deepEqual(held.releaseAll(), [0x62]);
  assert.deepEqual(held.releaseAll(), []);
});
