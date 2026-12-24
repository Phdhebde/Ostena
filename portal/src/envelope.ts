// The password of the vault, encrypted to this page alone (ADR-0038,
// section 13): the page makes a P-256 key for one display, the vault
// encrypts to it, and neither the core nor anything on the way can read
// what comes back. The private key cannot be exported, lives in memory and
// goes with the display. Mirror of `ostena_crypto::browser_envelope` and of
// `ostena_vault_proto::checkout::Display`; tests/envelope.test.mjs opens an
// envelope made by them.

/** What the core answers to a display. */
export interface ShownPassword {
  /** The sheet of the vault. */
  secret: string;
  version: number;
  /** When the vault changes the password, Unix seconds. */
  rotates_at: number;
  /** The envelope, base64url. */
  envelope: string;
}

/** A key made for one display. */
export interface PageKey {
  pair: CryptoKeyPair;
  /** Its public half, uncompressed point, base64url. */
  publicKey: string;
}

const SUITE = 0x0002;
const POINT = 65;
const BODY = 512;
const TAG = 16;
const CURVE = { name: "ECDH", namedCurve: "P-256" } as const;
const text = new TextEncoder();

function toBase64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}

function uuidBytes(id: string): Uint8Array<ArrayBuffer> {
  const hex = id.replace(/-/g, "");
  if (!/^[0-9a-f]{32}$/.test(hex)) {
    throw new Error("identifier");
  }
  return Uint8Array.from({ length: 16 }, (_, i) => Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16));
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** Makes the key of one display. */
export async function newPageKey(): Promise<PageKey> {
  const pair = await crypto.subtle.generateKey(CURVE, false, ["deriveBits"]);
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { pair, publicKey: toBase64Url(point) };
}

/** What the password is bound to: this request, this version of this sheet,
 *  and the time of its change. */
function associated(request: string, shown: ShownPassword): Uint8Array<ArrayBuffer> {
  const numbers = new DataView(new ArrayBuffer(12));
  numbers.setUint32(0, shown.version);
  numbers.setBigUint64(4, BigInt(shown.rotates_at));
  return concat(
    text.encode("ostena/vault/checkout/v1\0"),
    uuidBytes(request),
    uuidBytes(shown.secret),
    new Uint8Array(numbers.buffer),
  );
}

/** Opens the envelope of the request `request`; throws on anything that is
 *  not exactly for this key and this request. */
export async function openEnvelope(key: PageKey, request: string, shown: ShownPassword): Promise<string> {
  const bytes = fromBase64Url(shown.envelope);
  if (bytes.length !== 2 + POINT + BODY + TAG || new DataView(bytes.buffer).getUint16(0) !== SUITE) {
    throw new Error("envelope");
  }
  const point = bytes.slice(2, 2 + POINT);
  const theirs = await crypto.subtle.importKey("raw", point, CURVE, false, []);
  const agreed = await crypto.subtle.deriveBits({ name: "ECDH", public: theirs }, key.pair.privateKey, 256);
  const secret = await crypto.subtle.importKey("raw", agreed, "HKDF", false, ["deriveBits"]);
  const info = concat(text.encode("ostena/browser-envelope/v1\0"), point, fromBase64Url(key.publicKey));
  const okm = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info }, secret, 44 * 8),
  );
  const cipher = await crypto.subtle.importKey("raw", okm.slice(0, 32), "AES-GCM", false, ["decrypt"]);
  const plain = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: okm.slice(32), additionalData: associated(request, shown) },
      cipher,
      bytes.slice(2 + POINT),
    ),
  );
  okm.fill(0);
  const length = new DataView(plain.buffer).getUint16(0);
  if (length > plain.length - 2) {
    throw new Error("envelope");
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(plain.subarray(2, 2 + length));
  } finally {
    plain.fill(0);
  }
}
