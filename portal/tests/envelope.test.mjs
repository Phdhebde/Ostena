// The envelope of a password shown (ADR-0038, section 13): one made by the
// Rust side (`ostena_vault_proto::checkout::Display::seal`) opens here, for
// this key and this request only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { newPageKey, openEnvelope } from "../src/envelope.ts";

// A key of this test alone.
const JWK = {
  "key_ops": [
    "deriveBits"
  ],
  "ext": true,
  "kty": "EC",
  "x": "K5FSI1lABiD7JOcbCtf48W7VU_2jUYX363H_10rBZSo",
  "y": "zanv0Dezb9iDy2KAJeaOTP3bjGvQD7WyHBSDxul4moI",
  "crv": "P-256",
  "d": "YDcK-d-eL1njqjhdC-y1u99xJLs4htdpm7NL3VtvsY8"
};
const PUBLIC = "BCuRUiNZQAYg-yTnGwrX-PFu1VP9o1GF9-tx_9dKwWUqzanv0Dezb9iDy2KAJeaOTP3bjGvQD7WyHBSDxul4moI";
const REQUEST = "11111111-1111-1111-1111-111111111111";
const SHOWN = {
  "secret": "22222222-2222-2222-2222-222222222222",
  "version": 7,
  "rotates_at": 1800000900,
  "envelope": "AAIEXL7Z7zPYLDZH63KFCYbpWaa5-skPzHL-Frd8yC_XskqsgQGBZnJKUxiO95frPqnNDHX2AY4ibHK4Y3ZHUIstpOsl3QEk8lcUjsTq5enNjeDJuyzQwjTRRmeYR1hargeFzOv95u-3L7nPiYh3Xil2wQaNwIn9fq3KUWU8yfzNQpfuzNaPiawM2m0B0ZT3pXcYPZ5K45LcZP9tnSIzqjBHFSn724USe6dYf70ZmDbqbAW0kj60Z8m9mtCQxfFBt0YeAchQVB_wWZsMaZLAvdLrrUAPhx3WDxeHRe5mpogNkmnwGIZQm1dZSqaPB6YO9CLSuliXtjqUYSCU2tXq7rwa55q_xygr4xIHiMBMNdRklX54lqylGjuH6-A1hsFnEQcwE0oySyf-wicpjYYtoz7K1f3X7LjhXesjTrG81pQyIs9iXNlg6iaR_XGl9qub_PxIohLNlkNK3AMZwLswf_Kk_MTXRt82SCuMViVLgc-y2dXhfi6yMoCylkcnJx3CnsQfSozKOljqolPxiW_k11EJDtyATaLQsX9-Ft7KDv8AGIEa7QkFKzmh5__3FJ_yrH2YvbgSecxM_TdLOpgMhrHfst8xNdeqIVUvQfM-6pNDs8iQ1-wXuOt0iDdVgc8JnMzrK2b3hyy7WfJp9f7yeond50RvTXh0rVXiJ_taYjtHWetSVv0Modd2FQ3nrfcnsrMGfFlwcHrAYTLPTiAi73DVNBmgSLKHV_tx2XRueNdqpRePKktK6mJHhXRpRJ0u4zwvqbqLmmWmLMRSEAa5C5TlCA"
};

async function testKey() {
  const curve = { name: "ECDH", namedCurve: "P-256" };
  const privateKey = await crypto.subtle.importKey("jwk", JWK, curve, false, ["deriveBits"]);
  return { pair: { privateKey }, publicKey: PUBLIC };
}

test("the envelope of the vault opens for its page and its request", async () => {
  assert.equal(await openEnvelope(await testKey(), REQUEST, SHOWN), "Mot-de-passe déjà vu 42");
});

test("nothing opens for another request, version, date, key or byte", async () => {
  const key = await testKey();
  const flipped = SHOWN.envelope.slice(0, 200) + (SHOWN.envelope[200] === "A" ? "B" : "A") + SHOWN.envelope.slice(201);
  await assert.rejects(openEnvelope(key, "11111111-1111-1111-1111-111111111112", SHOWN));
  await assert.rejects(openEnvelope(key, REQUEST, { ...SHOWN, version: 8 }));
  await assert.rejects(openEnvelope(key, REQUEST, { ...SHOWN, rotates_at: SHOWN.rotates_at + 1 }));
  await assert.rejects(openEnvelope(key, REQUEST, { ...SHOWN, envelope: flipped }));
  await assert.rejects(openEnvelope(key, REQUEST, { ...SHOWN, envelope: SHOWN.envelope.slice(4) }));
  await assert.rejects(openEnvelope(await newPageKey(), REQUEST, SHOWN));
});

test("the private key of a page cannot leave it", async () => {
  const { pair, publicKey } = await newPageKey();
  assert.equal(pair.privateKey.extractable, false);
  assert.match(publicKey, /^[A-Za-z0-9_-]{87}$/);
  assert.notEqual(publicKey, (await newPageKey()).publicKey);
});
