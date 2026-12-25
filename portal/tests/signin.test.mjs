// The sign-in to Entra ID (ADR-0049, section 3): the page only opens an
// HTTPS address, and only takes the answer of its own sign-in, once.
import { test } from "node:test";
import assert from "node:assert/strict";
import { setTimeout as later } from "node:timers/promises";
import { CHANNEL, awaitAnswer, isAddress } from "../src/signin.ts";

test("only an https address opens", () => {
  assert.ok(isAddress("https://login.example/authorize?state=s"));
  for (const address of ["javascript:alert(1)", "http://login.example/", "login.example", ""]) {
    assert.ok(!isAddress(address), address);
  }
});

test("the answer of this sign-in only, once", async () => {
  const got = [];
  const stop = awaitAnswer("https://login.example/authorize?state=mine", (a) => got.push(a));
  const page = new BroadcastChannel(CHANNEL);
  for (const text of ["code=a&state=other", "code=a", { state: "mine" }, "code=b&state=mine", "code=c&state=mine"]) {
    page.postMessage(text);
  }
  await later(50);
  assert.deepEqual(got, ["code=b&state=mine"]);
  stop();
  page.close();
});

test("nothing is taken once the session is left", async () => {
  const got = [];
  awaitAnswer("https://login.example/authorize?state=mine", (a) => got.push(a))();
  const page = new BroadcastChannel(CHANNEL);
  page.postMessage("code=b&state=mine");
  await later(50);
  assert.deepEqual(got, []);
  page.close();
});
