// The pages of the people (ADR-0052): the login name proposed, the token of
// a link.
import { test } from "node:test";
import assert from "node:assert/strict";
import { initialsOf, invitationOf, isAdvice, loginOf, spaced } from "../src/people.ts";

test("the login name proposed is one the core takes", () => {
  assert.equal(loginOf("Thomas Girard"), "t.girard");
  assert.equal(loginOf("  Éloïse  Lefèvre-Œuvrard "), "e.oeuvrard");
  assert.equal(loginOf("Marc d'Ormesson"), "m.ormesson");
  assert.equal(loginOf("Sauvegarde"), "sauvegarde");
  assert.equal(loginOf("Анна"), "");
  assert.equal(loginOf(""), "");
  assert.ok(loginOf(`A ${"b".repeat(200)}`).length <= 64);
});

test("the initials of any name", () => {
  assert.equal(initialsOf("Thomas Girard"), "TG");
  assert.equal(initialsOf("Marie de la Tour"), "MT");
  assert.equal(initialsOf("root"), "R");
  assert.equal(initialsOf(""), "");
});

test("the token of a link, or an address that is not one", () => {
  const token = "q7Vw0y3cS1mXe5R8tKZbN2pLdGfHjU4aYiOoPxWvE6k";
  assert.equal(invitationOf(`#invitation/${token}`), token);
  assert.equal(invitationOf(`#invitation/${token}x`), "");
  assert.equal(invitationOf("#invitation/"), "");
  assert.equal(invitationOf("#people"), null);
  assert.equal(invitationOf(""), null);
});

test("only an advice can be gone against", () => {
  assert.ok(isAdvice("POL-E006") && isAdvice("ADV-E001"));
  assert.ok(!isAdvice("WEB-E004") && !isAdvice("PPL-E004"));
});

test("the key to type is read four by four", () => {
  assert.equal(spaced("JBSWY3DPEH"), "JBSW Y3DP EH");
  assert.equal(spaced(""), "");
});
