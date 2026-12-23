// The screen of an RDP session in the portal (ADR-0019, section 5): the
// agent relays the graphics pipeline of the target as it is; this module
// decodes it. H.264 (AVC420) goes to WebCodecs with the latency
// optimisation; everything else of the pipeline (solid fills, ClearCodec,
// Planar, uncompressed and alpha bitmaps, copies between surfaces, the
// cache of surfaces) goes to the surfaces of the WebAssembly module
// (EgfxScreen), which tell which rectangles changed. Bitmap updates
// (target without graphics pipeline) are decoded in WebAssembly too
// (RdpScreen). Each frame is acknowledged once drawn: the target paces
// itself on what the browser absorbs.
//
// Order is kept: while an H.264 picture is being decoded, the PDUs after
// it wait, so that a copy or a cache entry reads the picture, which is
// written back into its surface once drawn.
//
// The protocol core (ostena-web-client) stays the only parser of the
// frames; this module reads the EGFX PDUs it hands over, bounded by their
// own lengths.

import { FrameAcks } from "./frames";

/** What the viewer needs from the protocol core. */
export interface GraphicsLink {
  ackFrame(frameId: number, totalDecoded: number): void;
}

/** What the viewer needs from the WebAssembly bitmap screen. */
export interface BitmapScreen {
  apply(update: Uint8Array): number;
  takeChanged(): Uint16Array;
  region(x: number, y: number, width: number, height: number): Uint8Array;
}

/** Draws what changed on `screen` since the last call: a key on a still
 *  screen costs a few characters, not the whole picture (docs/bancs.md).
 *  Returns the pixels drawn. */
export function drawChanged(ctx: CanvasRenderingContext2D, screen: BitmapScreen): number {
  const [x, y, width, height] = screen.takeChanged();
  if (x === undefined || y === undefined || !width || !height) {
    return 0;
  }
  const pixels = new Uint8ClampedArray(screen.region(x, y, width, height));
  ctx.putImageData(new ImageData(pixels, width, height), x, y);
  return width * height;
}

/** What the viewer needs from the WebAssembly EGFX surfaces. */
export interface EgfxSurfaces {
  apply(pdus: Uint8Array): void;
  takeChanged(): Uint32Array;
  region(surface: number, x: number, y: number, width: number, height: number): Uint8Array;
  blit(surface: number, x: number, y: number, width: number, height: number, rgba: Uint8Array): void;
  origin(surface: number): Uint32Array;
  skipped(): number;
}

/** The decoder capability bits of the Hello (ostena-frame v2). */
export const AVC420 = 1;
export const TILES = 4;

const CMD_WIRE_TO_SURFACE_1 = 0x0001;
const CMD_START_FRAME = 0x000b;
const CMD_END_FRAME = 0x000c;
const CODEC_AVC420 = 0x000b;

/** What the browser decodes: the tiles always (WebAssembly), AVC420 when
 *  WebCodecs accepts a Constrained Baseline stream of the screen size,
 *  optimised for latency. */
export async function decoderCapabilities(width: number, height: number): Promise<number> {
  if (typeof VideoDecoder === "undefined") {
    return TILES;
  }
  const support = await VideoDecoder.isConfigSupported({
    codec: "avc1.42E033",
    codedWidth: width,
    codedHeight: height,
    optimizeForLatency: true,
  });
  return support.supported === true ? AVC420 | TILES : TILES;
}

interface Pending {
  surface: number;
  x: number;
  y: number;
  width: number;
  height: number;
}

/** A step that waits for the H.264 pictures before it. */
type Step = { pdu: Uint8Array } | { end: number; pdu: Uint8Array };

export class RdpViewer {
  private readonly ctx: CanvasRenderingContext2D;
  private decoder: VideoDecoder | undefined;
  private readonly pending: Pending[] = [];
  private waiting: Step[] = [];
  private frameId = 0;
  private readonly acks = new FrameAcks();
  /** Latency of each frame, from its EndFrame to its drawing (ms). */
  readonly latencies: number[] = [];
  private endedAt = new Map<number, number>();

  constructor(
    private readonly canvas: HTMLCanvasElement,
    private readonly link: GraphicsLink,
    private readonly bitmaps: BitmapScreen,
    private readonly surfaces: EgfxSurfaces,
  ) {
    const ctx = canvas.getContext("2d", { alpha: false, desynchronized: true });
    if (ctx === null) {
      throw new Error("canvas 2D indisponible");
    }
    this.ctx = ctx;
  }

  private videoDecoder(): VideoDecoder {
    if (this.decoder === undefined) {
      this.decoder = new VideoDecoder({
        output: (frame) => this.draw(frame),
        error: () => {
          this.decoder = undefined;
        },
      });
      this.decoder.configure({ codec: "avc1.42E033", optimizeForLatency: true });
    }
    return this.decoder;
  }

  /** Draws a decoded picture in its rectangle and writes it back into its
   *  surface, then runs what waited for it. */
  private draw(frame: VideoFrame): void {
    const at = this.pending.shift();
    if (at !== undefined) {
      const [ox, oy] = this.originOf(at.surface);
      const [x, y] = [ox + at.x, oy + at.y];
      this.ctx.drawImage(frame, 0, 0, at.width, at.height, x, y, at.width, at.height);
      if (at.width > 0 && at.height > 0) {
        const back = this.ctx.getImageData(x, y, at.width, at.height);
        this.surfaces.blit(at.surface, at.x, at.y, at.width, at.height, new Uint8Array(back.data.buffer));
      }
    }
    frame.close();
    this.resume();
  }

  private originOf(surface: number): [number, number] {
    const o = this.surfaces.origin(surface);
    return [o[0] ?? 0, o[1] ?? 0];
  }

  /** Runs the steps that waited, until the next H.264 picture. */
  private resume(): void {
    while (this.pending.length === 0 && this.waiting.length > 0) {
      const step = this.waiting.shift();
      if (step === undefined) {
        break;
      }
      if ("end" in step) {
        this.endFrame(step.end, step.pdu);
      } else {
        this.run(step.pdu);
      }
    }
    this.flushAcks();
  }

  /** Draws the rectangles of the surfaces that changed. */
  private paint(): void {
    const changed = this.surfaces.takeChanged();
    for (let i = 0; i + 7 <= changed.length; i += 7) {
      const [surface, x, y, w, h, ox, oy] = [
        changed[i] ?? 0,
        changed[i + 1] ?? 0,
        changed[i + 2] ?? 0,
        changed[i + 3] ?? 0,
        changed[i + 4] ?? 0,
        changed[i + 5] ?? 0,
        changed[i + 6] ?? 0,
      ];
      const pixels = this.surfaces.region(surface, x, y, w, h);
      // A fresh copy out of the WebAssembly memory: never shared.
      const data = new Uint8ClampedArray(pixels.buffer as ArrayBuffer, pixels.byteOffset, pixels.byteLength);
      this.ctx.putImageData(new ImageData(data, w, h), ox + x, oy + y);
    }
  }

  private endFrame(id: number, pdu: Uint8Array): void {
    // The surfaces follow the frames too (RemoteFX progressive).
    this.surfaces.apply(pdu);
    this.paint();
    this.endedAt.set(id, performance.now());
    this.acks.ended(id);
  }

  /** Acknowledges the frames whose pictures are all drawn. */
  private flushAcks(): void {
    if (this.pending.length > 0) {
      return;
    }
    for (const [id, decoded] of this.acks.take()) {
      this.link.ackFrame(id, decoded);
      const ended = this.endedAt.get(id);
      if (ended !== undefined) {
        this.latencies.push(performance.now() - ended);
        this.endedAt.delete(id);
      }
    }
  }

  /** A bitmap update (GraphicsKind 2). */
  bitmap(update: Uint8Array): void {
    this.bitmaps.apply(update);
    drawChanged(this.ctx, this.bitmaps);
  }

  /** EGFX PDUs, decompressed and validated by the agent (GraphicsKind 1). */
  egfx(data: Uint8Array): void {
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    let offset = 0;
    while (offset + 8 <= data.byteLength) {
      const length = view.getUint32(offset + 4, true);
      if (length < 8 || offset + length > data.byteLength) {
        throw new Error("PDU graphique tronquée");
      }
      const pdu = data.subarray(offset, offset + length);
      const cmd = view.getUint16(offset, true);
      if (cmd === CMD_END_FRAME) {
        const id = view.getUint32(offset + 8, true);
        if (this.pending.length > 0) {
          this.waiting.push({ end: id, pdu });
        } else {
          this.endFrame(id, pdu);
        }
      } else if (this.pending.length > 0) {
        this.waiting.push({ pdu });
      } else {
        this.run(pdu);
      }
      offset += length;
    }
    this.flushAcks();
  }

  /** One PDU, nothing waiting before it. */
  private run(pdu: Uint8Array): void {
    const view = new DataView(pdu.buffer, pdu.byteOffset, pdu.byteLength);
    const cmd = view.getUint16(0, true);
    if (cmd === CMD_START_FRAME) {
      this.frameId = view.getUint32(12, true);
    }
    if (cmd === CMD_WIRE_TO_SURFACE_1 && view.getUint16(10, true) === CODEC_AVC420) {
      this.avc420(view);
      return;
    }
    this.surfaces.apply(pdu);
  }

  /** An AVC420 bitmap (RDPGFX_WIRE_TO_SURFACE_PDU_1 and its metablock). */
  private avc420(view: DataView): void {
    // What the surfaces painted so far goes first.
    this.paint();
    const surface = view.getUint16(8, true);
    const [left, top] = [view.getUint16(13, true), view.getUint16(15, true)];
    const [right, bottom] = [view.getUint16(17, true), view.getUint16(19, true)];
    const length = view.getUint32(21, true);
    const stream = new DataView(view.buffer, view.byteOffset + 25, length);
    // RFX_AVC420_METABLOCK: rectangles and quantisation, then H.264.
    const regions = stream.getUint32(0, true);
    const h264 = new Uint8Array(
      stream.buffer,
      stream.byteOffset + 4 + regions * 10,
      length - 4 - regions * 10,
    );
    this.pending.push({
      surface,
      x: left,
      y: top,
      width: Math.max(0, right - left),
      height: Math.max(0, bottom - top),
    });
    this.videoDecoder().decode(
      new EncodedVideoChunk({
        type: isKey(h264) ? "key" : "delta",
        timestamp: this.frameId,
        data: h264,
      }),
    );
  }

  /** Bitmaps the surfaces skipped (RemoteFX). */
  get skipped(): number {
    return this.surfaces.skipped();
  }

  close(): void {
    this.decoder?.close();
    this.decoder = undefined;
  }
}

/** Whether an Annex B stream carries an IDR picture (NAL type 5). */
export function isKey(h264: Uint8Array): boolean {
  for (let i = 0; i + 3 < h264.length; i++) {
    if (h264[i] === 0 && h264[i + 1] === 0 && h264[i + 2] === 1) {
      if (((h264[i + 3] ?? 0) & 0x1f) === 5) {
        return true;
      }
    }
  }
  return false;
}
