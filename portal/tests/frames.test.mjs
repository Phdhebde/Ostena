// The acknowledgements of the graphics frames ([MS-RDPEGFX] 2.2.2.13):
// totalFramesDecoded counts the frames, pictures or not. Node's own test
// runner (type stripping of Node 22), no dependency.
import { test } from "node:test";
import assert from "node:assert/strict";
import { FrameAcks } from "../src/rdp/frames.ts";

test("a frame without picture counts as decoded", () => {
  const acks = new FrameAcks();
  // The first frame only resets the graphics and maps the surface.
  acks.ended(1);
  assert.deepEqual(acks.take(), [[1, 1]]);
});

test("frames are acknowledged in order, the count goes on", () => {
  const acks = new FrameAcks();
  acks.ended(1);
  assert.deepEqual(acks.take(), [[1, 1]]);
  acks.ended(2);
  acks.ended(3);
  assert.deepEqual(acks.take(), [
    [2, 2],
    [3, 3],
  ]);
  assert.deepEqual(acks.take(), []);
  acks.ended(7);
  assert.deepEqual(acks.take(), [[7, 4]]);
});
