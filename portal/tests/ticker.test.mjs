// The animation loop of the replay player: `running` stays true while a
// step runs, so the page shows « Pause » during playback and a click on
// the button does not pause a replay that is playing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Ticker } from "../src/rdp/ticker.ts";

/** Animation frames run by hand. */
function frames() {
  const queue = new Map();
  let next = 1;
  return {
    schedule: (callback) => {
      const handle = next++;
      queue.set(handle, callback);
      return handle;
    },
    cancel: (handle) => queue.delete(handle),
    pending: () => queue.size,
    run() {
      const due = [...queue.values()];
      queue.clear();
      for (const callback of due) {
        callback();
      }
    },
  };
}

test("running during the step and between frames", () => {
  const f = frames();
  const seen = [];
  const ticker = new Ticker(
    () => {
      seen.push(ticker.running);
      return true;
    },
    f.schedule,
    f.cancel,
  );
  assert.equal(ticker.running, false);
  ticker.start();
  assert.equal(ticker.running, true);
  f.run();
  f.run();
  assert.deepEqual(seen, [true, true]);
  assert.equal(ticker.running, true);
  assert.equal(f.pending(), 1);
});

test("a step that is done ends the loop", () => {
  const f = frames();
  let steps = 0;
  const ticker = new Ticker(() => ++steps < 2, f.schedule, f.cancel);
  ticker.start();
  f.run();
  assert.equal(ticker.running, true);
  f.run();
  assert.equal(ticker.running, false);
  assert.equal(f.pending(), 0);
  assert.equal(steps, 2);
});

test("a step that stops the loop is not scheduled again", () => {
  const f = frames();
  const ticker = new Ticker(
    () => {
      ticker.stop();
      return true;
    },
    f.schedule,
    f.cancel,
  );
  ticker.start();
  f.run();
  assert.equal(ticker.running, false);
  assert.equal(f.pending(), 0);
});

test("stop cancels the pending frame, start is idempotent", () => {
  const f = frames();
  let steps = 0;
  const ticker = new Ticker(
    () => {
      steps += 1;
      return true;
    },
    f.schedule,
    f.cancel,
  );
  ticker.start();
  ticker.start();
  assert.equal(f.pending(), 1);
  ticker.stop();
  assert.equal(f.pending(), 0);
  f.run();
  assert.equal(steps, 0);
  ticker.start();
  f.run();
  assert.equal(steps, 1);
});
