// When a VNC desktop is drawn: at once while little was drawn, then once
// per animation frame.
import { test } from "node:test";
import assert from "node:assert/strict";
import { AT_ONCE, Painter } from "../src/vnc/painter.ts";

/** A painter whose animation frames are run by hand. */
function painter() {
  const queue = new Map();
  let next = 1;
  const p = {
    drawn: 0,
    pixels: AT_ONCE,
    pending: () => queue.size,
    frame() {
      const due = [...queue.values()];
      queue.clear();
      for (const callback of due) {
        callback();
      }
    },
  };
  p.painter = new Painter(
    () => {
      p.drawn += 1;
      return p.pixels;
    },
    (callback) => {
      queue.set(next, callback);
      return next++;
    },
    (handle) => queue.delete(handle),
  );
  return p;
}

test("a change on a still screen is drawn without waiting for a frame", () => {
  const p = painter();
  p.painter.changed();
  assert.equal(p.drawn, 1);
  p.frame();
  assert.equal(p.drawn, 1);
  assert.equal(p.pending(), 0);
  p.painter.changed();
  assert.equal(p.drawn, 2);
});

test("a change that follows a small one in the same frame is drawn at once", () => {
  const p = painter();
  p.pixels = 1;
  p.painter.changed();
  p.painter.changed();
  assert.equal(p.drawn, 2);
  assert.equal(p.pending(), 1);
  // Not without end: small drawings add up.
  for (let i = 0; i < 100; i += 1) {
    p.painter.changed();
  }
  assert.equal(p.drawn, 16);
  p.frame();
  assert.equal(p.drawn, 17);
});

test("a burst is drawn once per frame, its last change included", () => {
  const p = painter();
  for (let i = 0; i < 10; i += 1) {
    p.painter.changed();
  }
  assert.equal(p.drawn, 1);
  p.frame();
  assert.equal(p.drawn, 2);
  p.painter.changed();
  assert.equal(p.drawn, 2);
  p.frame();
  assert.equal(p.drawn, 3);
  p.frame();
  assert.equal(p.drawn, 3);
  assert.equal(p.pending(), 0);
});

test("nothing is drawn once stopped", () => {
  const p = painter();
  p.painter.changed();
  p.painter.changed();
  p.painter.stop();
  assert.equal(p.pending(), 0);
  p.frame();
  assert.equal(p.drawn, 1);
});
