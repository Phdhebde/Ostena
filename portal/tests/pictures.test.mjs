// The images of an isolated browser: in order, the last one only when they
// come faster than they are decoded, none after the end.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Pictures } from "../src/vnc/pictures.ts";

function bench() {
  const pending = [];
  const seen = { drawn: [], closed: 0, broken: 0 };
  const pictures = new Pictures(
    (data) =>
      new Promise((resolve, reject) => {
        pending.push({
          done: () => resolve({ width: data[0], height: 1, close: () => (seen.closed += 1) }),
          fail: () => reject(new Error("no")),
        });
      }),
    (picture) => seen.drawn.push(picture.width),
    () => (seen.broken += 1),
  );
  const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
  return { pictures, pending, seen, settle };
}

test("the last image replaces those that wait", async () => {
  const { pictures, pending, seen, settle } = bench();
  for (const n of [1, 2, 3]) {
    pictures.show(new Uint8Array([n]));
  }
  assert.equal(pending.length, 1);
  pending[0].done();
  await settle();
  assert.equal(pending.length, 2);
  pending[1].done();
  await settle();
  assert.deepEqual(seen.drawn, [1, 3]);
  assert.equal(seen.closed, 2);
});

test("nothing is drawn once stopped", async () => {
  const { pictures, pending, seen, settle } = bench();
  pictures.show(new Uint8Array([1]));
  pictures.stop();
  pending[0].done();
  await settle();
  assert.deepEqual(seen, { drawn: [], closed: 1, broken: 0 });
});

test("an image that cannot be read is told once", async () => {
  const { pictures, pending, seen, settle } = bench();
  pictures.show(new Uint8Array([1]));
  pending[0].fail();
  await settle();
  assert.deepEqual(seen, { drawn: [], closed: 0, broken: 1 });
});
