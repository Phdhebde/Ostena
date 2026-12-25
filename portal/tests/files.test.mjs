// The files of an application in the isolated browser (src/vnc/files.ts),
// and the keys that wait for the text they paste (src/rdp/paste.ts). The
// frames are tested in ostena-web-client; here a client that only notes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { KeysAfterPaste } from "../src/rdp/paste.ts";
import { SessionFiles } from "../src/vnc/files.ts";

const TYPES = { request: 1, offer: 2, chunk: 3, end: 4, cancel: 5 };
const digest = (bytes) => new Uint8Array(createHash("sha256").update(bytes).digest());

/** A page with its files, and what it did. */
function page() {
  const said = [];
  const last = { transfer: 0, code: 0, data: new Uint8Array() };
  let leaving = 0;
  const client = {
    lastTransfer: () => last.transfer,
    lastCode: () => last.code,
    takeData: () => last.data,
    isSendingFiles: () => leaving-- > 0,
    answerFiles: (request, count) => said.push(["answer", request, count]),
    offerFile: (transfer, size, name) => said.push(["offer", transfer, Number(size), name]),
    fileBytes: (transfer, offset, data) => {
      leaving = 2;
      said.push(["bytes", transfer, Number(offset), data.length]);
    },
    endFile: (transfer, of) => said.push(["end", transfer, Buffer.from(of).toString("hex")]),
    cancelFile: (transfer, reason) => said.push(["cancel", transfer, reason]),
  };
  const state = { asked: [], passing: [], saved: [], ended: false };
  const files = new SessionFiles(client, TYPES, {
    queue: (action) => action(),
    ended: () => state.ended,
    asked: (multiple) => state.asked.push(multiple),
    passing: (passing) => state.passing.push(passing && `${passing.sending ? ">" : "<"} ${passing.name}`),
    save: (name, file) => state.saved.push([name, file]),
  });
  const frame = (type, transfer, data = new Uint8Array(), code = 0) => {
    Object.assign(last, { transfer, data, code });
    return files.frame(TYPES[type]);
  };
  return { files, frame, said, state };
}
const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

test("fichier reçu : enregistré entier, sous son nom", async () => {
  const { files, frame, state } = page();
  const name = new TextEncoder().encode("é.txt");
  frame("offer", 1, name);
  frame("chunk", 1, Uint8Array.of(1, 2));
  frame("chunk", 1, Uint8Array.of(3));
  frame("end", 1, digest(Uint8Array.of(1, 2, 3)));
  await settle();
  assert.equal(state.saved.length, 1);
  assert.equal(state.saved[0][0], "é.txt");
  assert.deepEqual(new Uint8Array(await state.saved[0][1].arrayBuffer()), Uint8Array.of(1, 2, 3));
  assert.deepEqual(state.passing, ["< é.txt", null]);
  // Stopped, or altered: nothing is saved.
  frame("offer", 2, name);
  frame("cancel", 2, undefined, 2);
  frame("offer", 3, name);
  frame("chunk", 3, Uint8Array.of(1));
  frame("end", 3, digest(Uint8Array.of(2)));
  await settle();
  assert.equal(state.saved.length, 1);
  assert.equal(state.passing.at(-1), null);
  assert.equal(files.frame(99), false);
});

test("fichiers envoyés : seulement à une demande, avec leur empreinte", async () => {
  const { files, frame, said, state } = page();
  const large = new Uint8Array(600 * 1024).fill(7);
  await files.give([new File(["x"], "rien.txt")]);
  assert.deepEqual(said, [], "rien n'est demandé");
  frame("request", 9, undefined, 1);
  assert.deepEqual(state.asked, [true]);
  await files.give([new File([large], "a.bin"), new File([], "vide")]);
  const [first, second] = [0x8000_0001, 0x8000_0002];
  assert.deepEqual(said, [
    ["answer", 9, 2],
    ["offer", first, large.length, "a.bin"],
    ["bytes", first, 0, 512 * 1024],
    ["bytes", first, 512 * 1024, 88 * 1024],
    ["end", first, Buffer.from(digest(large)).toString("hex")],
    ["offer", second, 0, "vide"],
    ["end", second, Buffer.from(digest(new Uint8Array())).toString("hex")],
  ]);
  assert.equal(state.passing.at(-1), null);
  said.length = 0;
  frame("request", 10);
  await files.give([]);
  assert.deepEqual(said, [["answer", 10, 0]]);
});

test("envoi refusé par l'agent : le reste ne part pas", async () => {
  const { files, frame, said, state } = page();
  frame("request", 1, undefined, 1);
  const sending = files.give([new File([new Uint8Array(2 * 1024 * 1024)], "a.bin"), new File(["b"], "b.txt")]);
  while (!said.some(([what]) => what === "bytes")) {
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
  frame("cancel", 0x8000_0001, undefined, 2);
  await sending;
  assert.ok(!said.some(([what]) => what === "end"));
  assert.ok(!said.some(([what, , , name]) => what === "offer" && name === "b.txt"));
  assert.equal(state.passing.at(-1), null);
});

test("collage : les touches attendent le texte, dans l'ordre", async () => {
  const done = [];
  let leaving = 2;
  let give;
  const keys = new KeysAfterPaste({
    canPaste: () => true,
    paste: () => new Promise((resolve) => (give = resolve)),
    isLeaving: () => leaving-- > 0,
  });
  keys.run(() => done.push("ctrl"));
  const pasted = keys.paste();
  keys.run(() => done.push("v"));
  void keys.paste();
  keys.run(() => done.push("v relâché"));
  await settle();
  assert.deepEqual(done, ["ctrl"]);
  give();
  await pasted;
  assert.deepEqual(done, ["ctrl", "v", "v relâché"]);
  // Without the right, nothing waits.
  const free = new KeysAfterPaste({ canPaste: () => false, paste: assert.fail, isLeaving: assert.fail });
  void free.paste();
  free.run(() => done.push("tout de suite"));
  assert.equal(done.at(-1), "tout de suite");
});
