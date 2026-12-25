// The address of a request of an application (src/federation.ts).
import assert from "node:assert/strict";
import { test } from "node:test";
import { asked } from "../src/federation.ts";

const ID = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";

test("a request, a refusal, and nothing else", () => {
  assert.deepEqual(asked(`#federation=${ID}`), { id: ID });
  assert.deepEqual(asked("#federation_error=FED-E001"), { code: "FED-E001" });
  for (const other of ["", "#home", "#federation", `#federation=${ID}x`, `#federation=../${ID}`, "#federation_error=<b>"]) {
    assert.equal(asked(other), null, other);
  }
});
