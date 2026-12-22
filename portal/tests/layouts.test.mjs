// The keyboard layout of the RDP desktops: read from the keys when the
// browser tells what they type, guessed from its language otherwise, never
// a value the agent does not know.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { LAYOUTS, SERVER_LAYOUT, deduce, isLayout } from "../src/rdp/layouts.ts";

const keys = (row) => new Map(Object.entries(row));
const QWERTY = { KeyQ: "q", KeyW: "w", KeyY: "y", KeyZ: "z", BracketLeft: "[", Semicolon: ";", Quote: "'", Slash: "/" };
const AZERTY = { KeyQ: "a", KeyW: "z", KeyY: "y", KeyZ: "w", BracketLeft: "^", Semicolon: "m", Quote: "ù", Slash: "!" };
const QWERTZ = { KeyQ: "q", KeyW: "w", KeyY: "z", KeyZ: "y" };

test("the keys of the browser decide, whatever its language", () => {
  assert.equal(deduce(keys({ ...AZERTY, Backslash: "*" }), "en-US"), 0x040c);
  assert.equal(deduce(keys({ ...AZERTY, Slash: "=", Backslash: "µ" }), "en-US"), 0x080c);
  assert.equal(deduce(keys({ ...QWERTY, Backslash: "\\" }), "fr-FR"), 0x0409);
  assert.equal(deduce(keys({ ...QWERTY, Backslash: "#" }), "fr-FR"), 0x0809);
  assert.equal(deduce(keys({ ...QWERTZ, Semicolon: "ö", Minus: "ß" }), "en-US"), 0x0407);
  assert.equal(deduce(keys({ ...QWERTZ, Semicolon: "ö", Minus: "'" }), "en-US"), 0x0807);
  assert.equal(deduce(keys({ ...QWERTZ, Semicolon: "é", Minus: "'" }), "en-US"), 0x100c);
  assert.equal(deduce(keys({ ...QWERTY, Slash: "é", Backslash: "<" }), "en-US"), 0x1009);
  assert.equal(deduce(keys({ ...QWERTY, Semicolon: "ñ", Equal: "¡" }), "en-US"), 0x040a);
  assert.equal(deduce(keys({ ...QWERTY, Semicolon: "ò" }), "en-US"), 0x0410);
  assert.equal(deduce(keys({ ...QWERTY, Semicolon: "ç", Quote: "º" }), "en-US"), 0x0816);
});

test("keys that match no layout of the list leave the one of the server", () => {
  // Dvorak, then Brazilian ABNT2.
  assert.equal(deduce(keys({ KeyQ: "'", KeyW: ",", KeyY: "f", Semicolon: "s" }), "en-US"), SERVER_LAYOUT);
  assert.equal(deduce(keys({ ...QWERTY, Semicolon: "ç", Quote: "~" }), "pt-BR"), SERVER_LAYOUT);
});

test("without the keys, the language of the browser", () => {
  assert.equal(deduce(null, "fr-FR"), 0x040c);
  assert.equal(deduce(null, "fr"), 0x040c);
  assert.equal(deduce(null, "fr-CH"), 0x100c);
  assert.equal(deduce(new Map(), "en-GB"), 0x0809);
  assert.equal(deduce(null, "ja"), SERVER_LAYOUT);
  assert.equal(deduce(null, ""), SERVER_LAYOUT);
});

test("the portal and the agent hold the same list", () => {
  const rust = readFileSync(new URL("../../crates/ostena-rdp/src/keyboard.rs", import.meta.url), "utf8");
  const list = /PORTAL_LAYOUTS: \[u32; \d+\] = \[([^\]]*)\]/.exec(rust)?.[1] ?? "";
  const known = [...list.matchAll(/0x([0-9a-f_]+),/g)].map((m) => Number.parseInt(m[1].replaceAll("_", ""), 16));
  assert.ok(known.length > 0);
  assert.deepEqual([...LAYOUTS].sort((a, b) => a - b), known);
  assert.ok(LAYOUTS.every(isLayout) && isLayout(SERVER_LAYOUT) && !isLayout(0x0411));
});
