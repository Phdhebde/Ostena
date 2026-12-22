// The information notice before a native access: shown once per session of
// the portal, never skipped because it could not be read.
import assert from "node:assert/strict";
import { test } from "node:test";
import { noticeGate } from "../src/native-notice.ts";

const notice = { configured: true, fr: "Vos sessions sont enregistrées.", en: "Your sessions are recorded." };

test("the notice is shown until the user went on, then no more", async () => {
  const gate = noticeGate(async () => notice);
  assert.equal(await gate.toShow(), notice);
  // Left without going on: shown again.
  assert.equal(await gate.toShow(), notice);
  gate.read();
  assert.equal(await gate.toShow(), null);
});

test("the next session of the portal reads it again", async () => {
  const gate = noticeGate(async () => notice);
  gate.read();
  gate.forget();
  assert.equal(await gate.toShow(), notice);
});

test("without [core.notice], nothing is shown", async () => {
  const gate = noticeGate(async () => ({ ...notice, configured: false }));
  assert.equal(await gate.toShow(), null);
});

test("a notice that cannot be read stops there, then can be retried", async () => {
  let down = true;
  const gate = noticeGate(async () => {
    if (down) {
      throw new Error("PORTAL-E001");
    }
    return notice;
  });
  await assert.rejects(gate.toShow());
  down = false;
  assert.equal(await gate.toShow(), notice);
});
