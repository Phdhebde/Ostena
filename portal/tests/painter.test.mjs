// When a VNC desktop is drawn: the first change at once, the next ones once
// per animation frame.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Painter } from "../src/vnc/painter.ts";

/** A painter whose animation frames are run by hand. */
function painter() {
  const queue = new Map();
  let next = 1;
  const p = {
    drawn: 0,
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
    () => (p.drawn += 1),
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
