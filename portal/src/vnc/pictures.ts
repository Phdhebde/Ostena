// The whole images of an isolated browser (ADR-0013): decoded by the
// browser out of the page, drawn in their order. Only the last one waits
// while another is decoded: a late image shows nothing anyone needs.

export interface Picture {
  readonly width: number;
  readonly height: number;
  close: () => void;
}

export class Pictures<P extends Picture> {
  private readonly decode: (data: Uint8Array) => Promise<P>;
  private readonly draw: (picture: P) => void;
  /** An image that cannot be read: the session is broken. */
  private readonly broken: () => void;
  private waiting: Uint8Array | null = null;
  private busy = false;
  private stopped = false;

  constructor(decode: (data: Uint8Array) => Promise<P>, draw: (picture: P) => void, broken: () => void) {
    this.decode = decode;
    this.draw = draw;
    this.broken = broken;
  }

  /** A new image came. */
  show(data: Uint8Array): void {
    this.waiting = data;
    if (!this.busy) {
      void this.run();
    }
  }

  stop(): void {
    this.stopped = true;
    this.waiting = null;
  }

  private async run(): Promise<void> {
    this.busy = true;
    while (this.waiting !== null) {
      const data = this.waiting;
      this.waiting = null;
      try {
        const picture = await this.decode(data);
        if (!this.stopped) {
          this.draw(picture);
        }
        picture.close();
      } catch {
        if (!this.stopped) {
          this.stop();
          this.broken();
        }
      }
    }
    this.busy = false;
  }
}
