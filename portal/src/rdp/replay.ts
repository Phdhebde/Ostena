// The player of the RDP recordings (ADR-0023, § 7). The recording is read
// by the strict reader of the core, compiled in the WebAssembly module
// (Replay), one message at a time; each message is drawn at its time by the
// viewer of the live session (RdpViewer): WebCodecs for H.264, the bitmap
// decoder of the module for the fallback. Nothing is acknowledged: there is
// no target to pace.
//
// To go back, the player starts again from the beginning (no key frame in
// the file, ADR-0023, § 3); forward, it draws without waiting.

import { RdpViewer } from "./viewer";
import type { BitmapScreen, EgfxSurfaces } from "./viewer";

/** What the player needs from the WebAssembly reader. */
export interface ReplaySource {
  width(): number;
  height(): number;
  next(): boolean;
  time(): number;
  kind(): number;
  takeData(): Uint8Array;
  complete(): boolean;
  error(): string | undefined;
  free(): void;
}

/** What the player needs from the WebAssembly bitmap screen. */
export interface FreeableScreen extends BitmapScreen {
  free(): void;
}

/** What the player needs from the WebAssembly EGFX surfaces. */
export interface FreeableSurfaces extends EgfxSurfaces {
  free(): void;
}

const KIND_EGFX = 1;
const KIND_BITMAP = 2;
/** Longest run of drawing in one animation frame, ms: the page stays
 *  responsive while the player catches up. */
const SLICE_MS = 12;

/** How a replay ended: complete, or the code that stopped its reading. */
export interface Ending {
  complete: boolean;
  error: string | undefined;
}

export class Player {
  private source: ReplaySource;
  private screen: FreeableScreen;
  private surfaces: FreeableSurfaces;
  private viewer: RdpViewer;
  /** The message read and not yet drawn: its time and kind. */
  private ahead: { time: number; kind: number } | null = null;
  /** Position in the recording, ms. */
  private position = 0;
  /** `performance.now()` at position 0, at the current speed. */
  private origin = 0;
  private speed = 1;
  private frame: number | undefined;
  private ended: Ending | null = null;
  private diagErrors = 0;
  private diagCount = 0;
  /** Called with the position at each animation frame, and at the end. */
  onProgress: (position: number) => void = () => {};
  onEnd: (ending: Ending) => void = () => {};

  constructor(
    private readonly canvas: HTMLCanvasElement,
    private readonly open: () => ReplaySource,
    private readonly makeScreen: (width: number, height: number) => FreeableScreen,
    private readonly makeSurfaces: () => FreeableSurfaces,
  ) {
    [this.source, this.screen, this.surfaces, this.viewer] = this.start();
  }

  private start(): [ReplaySource, FreeableScreen, FreeableSurfaces, RdpViewer] {
    const source = this.open();
    console.log(`rdpdiag replay start ${source.width()}x${source.height()}`);
    this.canvas.width = source.width();
    this.canvas.height = source.height();
    const screen = this.makeScreen(source.width(), source.height());
    const surfaces = this.makeSurfaces();
    const viewer = new RdpViewer(this.canvas, { ackFrame: () => {} }, screen, surfaces);
    const ctx = this.canvas.getContext("2d");
    if (ctx !== null) {
      ctx.fillStyle = "#000";
      ctx.fillRect(0, 0, this.canvas.width, this.canvas.height);
    }
    return [source, screen, surfaces, viewer];
  }

  get playing(): boolean {
    return this.frame !== undefined;
  }

  get width(): number {
    return this.canvas.width;
  }

  get height(): number {
    return this.canvas.height;
  }

  play(): void {
    if (this.playing || this.ended !== null) {
      return;
    }
    this.origin = performance.now() - this.position / this.speed;
    this.frame = requestAnimationFrame(() => this.tick());
  }

  pause(): void {
    if (this.frame !== undefined) {
      cancelAnimationFrame(this.frame);
      this.frame = undefined;
    }
  }

  /** Plays `speed` times faster (1, 2, 4, 8…). */
  setSpeed(speed: number): void {
    this.speed = speed;
    this.origin = performance.now() - this.position / speed;
  }

  /** Back to the beginning, paused. */
  restart(): void {
    this.pause();
    this.release();
    [this.source, this.screen, this.surfaces, this.viewer] = this.start();
    this.ahead = null;
    this.position = 0;
    this.ended = null;
    this.onProgress(0);
  }

  /** Goes to `position` (ms), paused: from the beginning if it is behind. */
  seek(position: number): void {
    const wasPlaying = this.playing;
    if (position < this.position) {
      this.restart();
    }
    this.pause();
    this.drawUntil(position, Number.POSITIVE_INFINITY);
    this.position = Math.max(this.position, position);
    this.onProgress(this.position);
    if (wasPlaying) {
      this.play();
    }
  }

  private tick(): void {
    this.frame = undefined;
    const target = (performance.now() - this.origin) * this.speed;
    const caughtUp = this.drawUntil(target, performance.now() + SLICE_MS);
    if (caughtUp) {
      this.position = target;
    }
    this.onProgress(this.position);
    if (this.ended === null) {
      this.frame = requestAnimationFrame(() => this.tick());
    }
  }

  /** Draws the messages up to `target` ms, until `deadline`; whether it
   *  reached the target. */
  private drawUntil(target: number, deadline: number): boolean {
    for (;;) {
      if (this.ahead === null) {
        if (!this.source.next()) {
          this.finish();
          return true;
        }
        this.ahead = { time: this.source.time(), kind: this.source.kind() };
        if (this.diagCount < 10) {
          console.log(`rdpdiag replay read t=${this.ahead.time} kind=${this.ahead.kind} target=${target}`);
        }
      }
      if (this.ahead.time > target) {
        return true;
      }
      if (performance.now() > deadline) {
        this.position = this.ahead.time;
        return false;
      }
      const data = this.source.takeData();
      try {
        if (this.ahead.kind === KIND_EGFX) {
          this.viewer.egfx(data);
        } else if (this.ahead.kind === KIND_BITMAP) {
          this.viewer.bitmap(data);
        }
      } catch (e) {
        // A message the viewer cannot draw: the recording goes on, as the
        // live session would have shown it.
        this.diagErrors += 1;
        if (this.diagErrors <= 20) {
          console.log(`rdpdiag replay error kind=${this.ahead?.kind} ${String(e)}`);
        }
      }
      this.diagCount += 1;
      if (this.diagCount <= 40 || this.diagCount % 500 === 0) {
        const head = Array.from(data.subarray(0, 12)).join(",");
        console.log(`rdpdiag replay #${this.diagCount} t=${this.ahead?.time} kind=${this.ahead?.kind} len=${data.length} head=${head}`);
      }
      this.position = this.ahead.time;
      this.ahead = null;
    }
  }

  private finish(): void {
    if (this.ended !== null) {
      return;
    }
    this.ended = { complete: this.source.complete(), error: this.source.error() };
    console.log(`rdpdiag replay end complete=${this.ended.complete} error=${this.ended.error} count=${this.diagCount} position=${this.position}`);
    this.pause();
    this.onEnd(this.ended);
  }

  private release(): void {
    this.viewer.close();
    this.screen.free();
    this.surfaces.free();
    this.source.free();
  }

  close(): void {
    this.pause();
    this.release();
  }
}

/** A duration in ms as m:ss, or h:mm:ss. */
export function clock(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const [h, m, s] = [Math.floor(total / 3600), Math.floor((total % 3600) / 60), total % 60];
  const ss = String(s).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${ss}` : `${m}:${ss}`;
}
