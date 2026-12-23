// The H.264 pictures of an RDP desktop: only what changed is drawn, in
// order, and nothing overtakes a picture being converted.
import { test } from "node:test";
import assert from "node:assert/strict";
import { changedArea, RdpViewer } from "../src/rdp/viewer.ts";

/** The metablock of `rects` ([left, top, right, bottom]), as [MS-RDPEGFX]. */
function metablock(rects) {
  const view = new DataView(new ArrayBuffer(4 + rects.length * 10));
  view.setUint32(0, rects.length, true);
  rects.flat().forEach((v, i) => view.setUint16(4 + i * 2, v, true));
  return view;
}

function pdu(cmd, body) {
  const out = new Uint8Array(8 + body.length);
  const view = new DataView(out.buffer);
  view.setUint16(0, cmd, true);
  view.setUint32(4, out.length, true);
  out.set(body, 8);
  return out;
}

/** WIRE_TO_SURFACE_1, AVC420, on surface 1. */
function picture([left, top, right, bottom], rects) {
  const meta = new Uint8Array(metablock(rects).buffer);
  const h264 = [0, 0, 1, 0x65];
  const body = new Uint8Array(17 + meta.length + h264.length);
  const view = new DataView(body.buffer);
  view.setUint16(0, 1, true);
  view.setUint16(2, 0x000b, true);
  [left, top, right, bottom].forEach((v, i) => view.setUint16(5 + i * 2, v, true));
  view.setUint32(13, meta.length + h264.length, true);
  body.set(meta, 17);
  body.set(h264, 17 + meta.length);
  return pdu(0x0001, body);
}

function end(id) {
  const body = new Uint8Array(4);
  new DataView(body.buffer).setUint32(0, id, true);
  return pdu(0x000c, body);
}

/** A viewer whose decoder and canvas write down what they are asked. */
function viewer({ converts = true } = {}) {
  const log = [];
  let output;
  globalThis.VideoDecoder = class {
    constructor(init) {
      output = init.output;
    }
    configure() {}
    decode() {}
    close() {}
  };
  globalThis.EncodedVideoChunk = class {};
  globalThis.ImageData = class {
    constructor(data, width, height) {
      Object.assign(this, { data, width, height });
    }
  };
  globalThis.reportError = (e) => log.push(`error ${e}`);
  const ctx = {
    putImageData: (image, x, y) => log.push(`put ${image.width}x${image.height} at ${x},${y}`),
    drawImage: (_, ...at) => log.push(`draw ${at.join()}`),
    getImageData: (x, y, w, h) => ({ data: new Uint8ClampedArray(w * h * 4) }),
  };
  const surfaces = {
    apply: (data) => log.push(`apply ${data[0]}`),
    takeChanged: () => new Uint32Array(),
    origin: () => new Uint32Array([100, 50]),
    blit: (_, x, y, w, h, rgba) => log.push(`blit ${w}x${h} at ${x},${y}, ${rgba.length} bytes`),
  };
  const conversions = [];
  const frame = () => ({
    allocationSize: ({ rect }) => (converts ? rect.width * rect.height * 4 : 1),
    copyTo: () => new Promise((resolve) => conversions.push(resolve)),
    close: () => log.push("close"),
  });
  const v = new RdpViewer({ getContext: () => ctx }, { ackFrame: (id) => log.push(`ack ${id}`) }, {}, surfaces);
  const settle = () => new Promise((resolve) => setImmediate(resolve));
  return { v, log, settle, decoded: () => output(frame()), converted: () => conversions.shift()() };
}

test("the changed part is the bounds of the rectangles, on even pixels, inside the picture", () => {
  assert.deepEqual(changedArea(metablock([[33, 161, 47, 175]]), 1, 1280, 720), {
    x: 32,
    y: 160,
    width: 16,
    height: 16,
  });
  assert.deepEqual(
    changedArea(
      metablock([
        [0, 700, 10, 730],
        [100, 20, 110, 30],
      ]),
      2,
      105,
      719,
    ),
    { x: 0, y: 20, width: 105, height: 699 },
  );
  assert.deepEqual(changedArea(metablock([]), 0, 64, 64).width, 0);
});

test("only the changed part is converted, drawn and written back", async () => {
  const { v, log, settle, decoded, converted } = viewer();
  v.egfx(picture([0, 0, 1280, 720], [[32, 160, 48, 192]]));
  decoded();
  await settle();
  converted();
  await settle();
  assert.deepEqual(log, ["put 16x32 at 132,210", "blit 16x32 at 32,160, 2048 bytes", "close"]);
});

test("what follows a picture waits until it is drawn", async () => {
  const { v, log, settle, decoded, converted } = viewer();
  v.egfx(picture([0, 0, 64, 64], [[0, 0, 2, 2]]));
  v.egfx(end(1));
  v.egfx(picture([0, 0, 64, 64], [[4, 4, 6, 6]]));
  v.egfx(end(2));
  decoded();
  await settle();
  assert.deepEqual(log, []);
  converted();
  await settle();
  // The second picture goes to the decoder only then.
  assert.deepEqual(log, ["put 2x2 at 100,50", "blit 2x2 at 0,0, 16 bytes", "close", "apply 12"]);
  decoded();
  await settle();
  converted();
  await settle();
  assert.deepEqual(log.slice(4), [
    "put 2x2 at 104,54",
    "blit 2x2 at 4,4, 16 bytes",
    "close",
    "apply 12",
    "ack 1",
    "ack 2",
  ]);
});

test("a browser that does not convert draws the picture and reads it back", async () => {
  const { v, log, settle, decoded } = viewer({ converts: false });
  v.egfx(picture([0, 0, 64, 64], [[2, 4, 6, 8]]));
  decoded();
  await settle();
  assert.deepEqual(log, ["draw 2,4,4,4,102,54,4,4", "blit 4x4 at 2,4, 64 bytes", "close"]);
});

test("a picture away from the corner of its surface is drawn whole", async () => {
  const { v, log, settle, decoded, converted } = viewer();
  v.egfx(picture([64, 32, 128, 64], [[70, 40, 72, 42]]));
  decoded();
  await settle();
  converted();
  await settle();
  assert.equal(log[0], "put 64x32 at 164,82");
});

test("a picture converted after the end is not drawn", async () => {
  const { v, log, settle, decoded, converted } = viewer();
  v.egfx(picture([0, 0, 64, 64], [[0, 0, 2, 2]]));
  decoded();
  await settle();
  v.close();
  converted();
  await settle();
  assert.deepEqual(log, ["close"]);
});
