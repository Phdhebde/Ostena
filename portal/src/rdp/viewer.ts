// The screen of an RDP session in the portal (ADR-0019, section 5): the
// agent relays the graphics pipeline of the target as it is; this module
// decodes it. H.264 (AVC420) goes to WebCodecs with the latency
// optimisation, solid fills are drawn directly, bitmap updates (target
// without graphics pipeline) are decoded in WebAssembly (RdpScreen). Each
// frame is acknowledged once drawn: the target paces itself on what the
// browser absorbs.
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
  rgba(): Uint8Array;
}

/** The decoder capability bits of the Hello (ostena-frame v2). */
export const AVC420 = 1;

const CMD_WIRE_TO_SURFACE_1 = 0x0001;
const CMD_SOLID_FILL = 0x0004;
const CMD_CREATE_SURFACE = 0x0009;
const CMD_START_FRAME = 0x000b;
const CMD_END_FRAME = 0x000c;
const CMD_RESET_GRAPHICS = 0x000e;
const CODEC_AVC420 = 0x000b;

/** What the browser decodes: AVC420 when WebCodecs accepts a Constrained
 *  Baseline stream of the screen size, optimised for latency. */
export async function decoderCapabilities(width: number, height: number): Promise<number> {
  if (typeof VideoDecoder === "undefined") {
    return 0;
  }
  const support = await VideoDecoder.isConfigSupported({
    codec: "avc1.42E033",
    codedWidth: width,
    codedHeight: height,
    optimizeForLatency: true,
  });
  return support.supported === true ? AVC420 : 0;
}

interface Pending {
  x: number;
  y: number;
}

export class RdpViewer {
  private readonly ctx: CanvasRenderingContext2D;
  private decoder: VideoDecoder | undefined;
  private readonly pending: Pending[] = [];
  private frameId = 0;
  private readonly acks = new FrameAcks();
  private diagDrawn = 0;
  private diagPdus = 0;
  /** Latency of each frame, from its EndFrame to its drawing (ms). */
  readonly latencies: number[] = [];
  private endedAt = new Map<number, number>();

  constructor(
    private readonly canvas: HTMLCanvasElement,
    private readonly link: GraphicsLink,
    private readonly bitmaps: BitmapScreen,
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
        error: (e) => {
          console.log(`rdpdiag decoder error ${e.name}: ${e.message}`);
          this.decoder = undefined;
        },
      });
      this.decoder.configure({ codec: "avc1.42E033", optimizeForLatency: true });
    }
    return this.decoder;
  }

  private draw(frame: VideoFrame): void {
    const at = this.pending.shift() ?? { x: 0, y: 0 };
    this.ctx.drawImage(frame, at.x, at.y);
    this.diagDrawn += 1;
    if (this.diagDrawn <= 5) {
      console.log(`rdpdiag drawn ${frame.displayWidth}x${frame.displayHeight} at ${at.x},${at.y}`);
    }
    frame.close();
    this.flushAcks();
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
    const { width, height } = this.canvas;
    const image = new ImageData(new Uint8ClampedArray(this.bitmaps.rgba()), width, height);
    this.ctx.putImageData(image, 0, 0);
  }

  /** EGFX PDUs, decompressed and validated by the agent (GraphicsKind 1). */
  egfx(data: Uint8Array): void {
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    let offset = 0;
    while (offset + 8 <= data.byteLength) {
      const cmd = view.getUint16(offset, true);
      const length = view.getUint32(offset + 4, true);
      if (length < 8 || offset + length > data.byteLength) {
        throw new Error("PDU graphique tronquée");
      }
      this.pdu(cmd, new DataView(data.buffer, data.byteOffset + offset + 8, length - 8));
      offset += length;
    }
  }

  private pdu(cmd: number, body: DataView): void {
    this.diagPdus += 1;
    if (this.diagPdus <= 60) {
      const extra = cmd === CMD_WIRE_TO_SURFACE_1 ? ` codec=${body.getUint16(2, true)} rect=${body.getUint16(5, true)},${body.getUint16(7, true)},${body.getUint16(9, true)},${body.getUint16(11, true)} len=${body.getUint32(13, true)}` : "";
      console.log(`rdpdiag pdu ${cmd} pending=${this.pending.length}${extra}`);
    }
    switch (cmd) {
      case CMD_RESET_GRAPHICS:
      case CMD_CREATE_SURFACE:
        return;
      case CMD_START_FRAME:
        this.frameId = body.getUint32(4, true);
        return;
      case CMD_END_FRAME: {
        const id = body.getUint32(0, true);
        this.endedAt.set(id, performance.now());
        this.acks.ended(id);
        this.flushAcks();
        return;
      }
      case CMD_SOLID_FILL: {
        const [b, g, r] = [body.getUint8(2), body.getUint8(3), body.getUint8(4)];
        this.ctx.fillStyle = `rgb(${r} ${g} ${b})`;
        const count = body.getUint16(6, true);
        for (let i = 0; i < count; i++) {
          const at = 8 + i * 8;
          const [left, top] = [body.getUint16(at, true), body.getUint16(at + 2, true)];
          const [right, bottom] = [body.getUint16(at + 4, true), body.getUint16(at + 6, true)];
          this.ctx.fillRect(left, top, right - left, bottom - top);
        }
        return;
      }
      case CMD_WIRE_TO_SURFACE_1: {
        if (body.getUint16(2, true) !== CODEC_AVC420) {
          return;
        }
        const [left, top] = [body.getUint16(5, true), body.getUint16(7, true)];
        const length = body.getUint32(13, true);
        const stream = new DataView(body.buffer, body.byteOffset + 17, length);
        // RFX_AVC420_METABLOCK: rectangles and quantisation, then H.264.
        const regions = stream.getUint32(0, true);
        const h264 = new Uint8Array(
          stream.buffer,
          stream.byteOffset + 4 + regions * 10,
          length - 4 - regions * 10,
        );
        this.pending.push({ x: left, y: top });
        if (this.diagPdus <= 200) console.log(`rdpdiag avc regions=${regions} key=${isKey(h264)} h264=${h264.length} head=${Array.from(h264.subarray(0, 8)).join(",")}`);
        try {
          this.videoDecoder().decode(
            new EncodedVideoChunk({
              type: isKey(h264) ? "key" : "delta",
              timestamp: this.frameId,
              data: h264,
            }),
          );
        } catch (e) {
          console.log(`rdpdiag decode threw ${String(e)}`);
          throw e;
        }
        return;
      }
      default:
        return;
    }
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
