// The pictures of a recorded VNC screen (ADR-0029, section 10): each
// message of the recording is `width u16 ‖ height u16 ‖ access unit`
// (big-endian, Annex B), encoded by the agent; WebCodecs decodes them and
// the canvas takes the size of the screen. A picture before the first key
// picture of its size cannot be decoded: it is skipped.

/** The size and the access unit of a message, or `null` if too short. */
export function parsePicture(
  data: Uint8Array,
): { width: number; height: number; h264: Uint8Array } | null {
  if (data.length < 5) {
    return null;
  }
  const width = ((data[0] ?? 0) << 8) | (data[1] ?? 0);
  const height = ((data[2] ?? 0) << 8) | (data[3] ?? 0);
  if (width === 0 || height === 0) {
    return null;
  }
  return { width, height, h264: data.subarray(4) };
}

/** NAL units of an Annex B stream: the type and the offset of each header. */
function nals(h264: Uint8Array): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  for (let i = 0; i + 3 < h264.length; i++) {
    if (h264[i] === 0 && h264[i + 1] === 0 && h264[i + 2] === 1) {
      out.push([(h264[i + 3] ?? 0) & 0x1f, i + 3]);
      i += 2;
    }
  }
  return out;
}

/** Whether the access unit is a key (IDR) picture. */
export function isKeyPicture(h264: Uint8Array): boolean {
  return nals(h264).some(([type]) => type === 5);
}

/** The codec string of the sequence parameter set (`avc1.PPCCLL`). */
export function codecOf(h264: Uint8Array): string | null {
  const sps = nals(h264).find(([type]) => type === 7);
  if (sps === undefined || sps[1] + 3 >= h264.length) {
    return null;
  }
  const hex = (b: number | undefined) => (b ?? 0).toString(16).padStart(2, "0").toUpperCase();
  const at = sps[1];
  return `avc1.${hex(h264[at + 1])}${hex(h264[at + 2])}${hex(h264[at + 3])}`;
}

export class ScreenViewer {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D | null;
  private decoder: VideoDecoder | undefined;
  private codec = "";
  private width = 0;
  private height = 0;
  private count = 0;

  constructor(canvas: HTMLCanvasElement) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d", { alpha: false });
  }

  /** Decodes one picture of the recording; drawn when decoded. */
  picture(data: Uint8Array): void {
    const picture = parsePicture(data);
    if (picture === null || typeof VideoDecoder === "undefined") {
      return;
    }
    const { width, height, h264 } = picture;
    const key = isKeyPicture(h264);
    const resized = width !== this.width || height !== this.height;
    if (key) {
      const codec = codecOf(h264) ?? "avc1.42C033";
      if (this.decoder === undefined || codec !== this.codec || resized) {
        this.reset();
        this.decoder = new VideoDecoder({
          output: (frame) => this.draw(frame),
          error: () => {
            this.decoder = undefined;
          },
        });
        this.decoder.configure({ codec, optimizeForLatency: true });
        this.codec = codec;
      }
      if (resized) {
        this.width = width;
        this.height = height;
        this.canvas.width = width;
        this.canvas.height = height;
      }
    } else if (resized) {
      return;
    }
    if (this.decoder === undefined) {
      return;
    }
    this.decoder.decode(
      new EncodedVideoChunk({
        type: key ? "key" : "delta",
        timestamp: this.count * 1000,
        data: h264,
      }),
    );
    this.count += 1;
  }

  private draw(frame: VideoFrame): void {
    // The decoded picture is cropped to an even size: the canvas keeps the
    // size of the screen.
    this.ctx?.drawImage(frame, 0, 0);
    frame.close();
  }

  private reset(): void {
    if (this.decoder !== undefined && this.decoder.state !== "closed") {
      this.decoder.close();
    }
    this.decoder = undefined;
  }

  close(): void {
    this.reset();
  }
}
