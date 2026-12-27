// The pages of the long lists.
import { test } from "node:test";
import assert from "node:assert/strict";
import { numbersAround, pageOf, pagesIn } from "../src/pages.ts";

test("how many pages", () => {
  assert.equal(pagesIn(0, 25), 1);
  assert.equal(pagesIn(25, 25), 1);
  assert.equal(pagesIn(26, 25), 2);
  assert.equal(pagesIn(138, 25), 6);
});

test("the numbers around a page", () => {
  assert.deepEqual(numbersAround(1, 1), [1]);
  assert.deepEqual(numbersAround(1, 6), [1, 2, null, 6]);
  assert.deepEqual(numbersAround(3, 6), [1, 2, 3, 4, 5, 6]);
  assert.deepEqual(numbersAround(10, 20), [1, null, 9, 10, 11, null, 20]);
  assert.deepEqual(numbersAround(6, 6), [1, null, 5, 6]);
});

test("a part of a list", () => {
  const list = Array.from({ length: 30 }, (_, i) => i);
  assert.deepEqual(pageOf(list, 2, 25), [25, 26, 27, 28, 29]);
  assert.deepEqual(pageOf(list, 3, 25), []);
});
