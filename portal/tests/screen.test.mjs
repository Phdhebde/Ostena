// The pictures of a recorded VNC screen (ADR-0029, section 10): size,
// key pictures and codec string read from the access units of the agent.
import { test } from "node:test";
import assert from "node:assert/strict";
import { codecOf, isKeyPicture, parsePicture } from "../src/vnc/screen.ts";

// SPS (Constrained Baseline, level 4.0), PPS, IDR slice; then a P slice.
const idr = Uint8Array.from([
  0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x28, 0xf4, 0, 0, 0, 1, 0x68, 0xce, 0, 0, 0, 1, 0x65, 0xb8,
]);
const p = Uint8Array.from([0, 0, 0, 1, 0x41, 0x9a]);

test("a message is its size and its access unit", () => {
  const message = Uint8Array.from([0x07, 0x80, 0x04, 0x38, ...p]);
  const picture = parsePicture(message);
  assert.equal(picture?.width, 1920);
  assert.equal(picture?.height, 1080);
  assert.deepEqual([...(picture?.h264 ?? [])], [...p]);
  assert.equal(parsePicture(Uint8Array.from([0, 0, 0, 1, 0x41])), null);
  assert.equal(parsePicture(Uint8Array.from([0, 8, 0])), null);
});

test("key pictures and the codec of their parameter set", () => {
  assert.equal(isKeyPicture(idr), true);
  assert.equal(isKeyPicture(p), false);
  assert.equal(codecOf(idr), "avc1.42C028");
  assert.equal(codecOf(p), null);
});
