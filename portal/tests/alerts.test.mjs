// The pages of the alerts (ADR-0066): what is sent, what is kept, and a
// password that does not follow to another server.
import { test } from "node:test";
import assert from "node:assert/strict";
import { changeOf, draftOf, newKey, reasonOf, secretAgain, stateOf, TOPICS } from "../src/alerts.ts";

const settings = { name: "Équipe", topics: ["health", "requests"], with_names: false, language: "fr", classic_tls: false, enabled: true };
const mail = {
  id: "x",
  kind: "email",
  server: "smtp.a.test:587",
  settings: { ...settings, mail: { security: "tls", sender: "o@a.test", recipients: ["b@a.test", "c@a.test"], login: "o" } },
  has_secret: true,
  has_authority: true,
};
const hook = { id: "y", kind: "webhook", server: "a.test:443", settings, has_secret: true, has_authority: false };

test("what does not change is not sent", () => {
  const change = changeOf(draftOf(mail, "en"), mail);
  assert.deepEqual(change, { settings: { ...mail.settings, topics: ["requests", "health"] } });
  assert.deepEqual(changeOf(draftOf(hook, "en"), hook), { settings: { ...settings, topics: ["requests", "health"] } });
});

test("a password is typed again for another server", () => {
  const draft = draftOf(mail, "fr");
  assert.equal(secretAgain(draft, mail), false);
  assert.equal(secretAgain({ ...draft, address: "smtp.b.test:587" }, mail), true);
  assert.equal(secretAgain({ ...draft, own: false }, mail), true);
  assert.equal(secretAgain({ ...draft, address: "smtp.b.test:587", login: "" }, mail), false);
  assert.equal(secretAgain({ ...draftOf(null, "fr"), login: "o" }, null), true);
  assert.equal(changeOf({ ...draft, own: false }, mail).authority, "");
  // Without a login, a password typed before goes nowhere.
  assert.equal("secret" in changeOf({ ...draft, login: " ", secret: "x" }, mail), false);
});

test("a new destination says it all, and recipients are read as typed", () => {
  const draft = { ...draftOf(null, "en"), name: " Ops ", address: "smtp.a.test:25", sender: "o@a.test", recipients: "a@a.test, b@a.test\n\nc@a.test;" };
  assert.deepEqual(draft.topics, TOPICS);
  const change = changeOf(draft, null);
  assert.deepEqual(change.settings.mail, { security: "starttls", sender: "o@a.test", recipients: ["a@a.test", "b@a.test", "c@a.test"] });
  assert.equal(change.settings.name, "Ops");
  assert.equal(change.address, "smtp.a.test:25");
  assert.equal("authority" in change, false);
});

test("a key comes, stays or goes", () => {
  const draft = draftOf(hook, "fr");
  assert.equal(changeOf({ ...draft, signed: false }, hook).secret, "");
  assert.match(newKey(), /^[0-9a-f]{64}$/);
  assert.equal(changeOf({ ...draft, secret: "ab" }, hook).secret, "ab");
  // The settings of a mail stay out of another kind.
  assert.equal("mail" in changeOf({ ...draft, sender: "o@a.test" }, hook).settings, false);
});

test("why a message did not leave, and how a destination is", () => {
  assert.deepEqual(reasonOf("[ALR-E003] message refusé (HTTP 503)"), { code: "ALR-E003", answer: "HTTP 503" });
  assert.deepEqual(reasonOf("[ALR-E001] nom introuvable"), { code: "ALR-E001", answer: "" });
  assert.equal(stateOf(hook), "ready");
  assert.equal(stateOf({ ...hook, sent_at: 5 }), "working");
  assert.equal(stateOf({ ...hook, sent_at: 5, failing_since: 6 }), "failing");
  assert.equal(stateOf({ ...hook, failing_since: 6, settings: { ...settings, enabled: false } }), "off");
});
