// The player of the RDP recordings (ADR-0023, § 7). The recording is read
// by the strict reader of the core, compiled in the WebAssembly module
// (Replay), one message at a time; each message is drawn at its time by the
// viewer of the live session (RdpViewer): WebCodecs for H.264, the bitmap
// decoder of the module for the fallback. Nothing is acknowledged: there is
// no target to pace.
//
// To go back, the player starts again from the beginning (no key frame in
// the file, ADR-0023, § 3); forward, it draws without waiting.
//
// A VNC recording (ADR-0029, section 10) has pictures of the screen only
// (kind 3), decoded by WebCodecs (ScreenViewer). That of an isolated
// browser (ADR-0013) has whole images (kind 4), decoded by the browser out
// of the page, and the journal line of each request (kind 5).
//
// The recording comes window after window (plan M3, PR 14b): the reader
// says when it has read every byte fed (`starving`), the player then asks
// its feed for the next window and waits, its clock stopped. The page
// holds one window and the message being drawn, whatever the size of the
// recording.

import type { Feed } from "../cast-player.ts";
import { Pictures } from "../vnc/pictures";
import { ScreenViewer } from "../vnc/screen";
import { Ticker } from "./ticker";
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
  /** Takes the next window. */
  feed(bytes: Uint8Array): void;
  /** No more windows will come. */
  endInput(): void;
  /** `next()` gave `false` for want of bytes, not at the end. */
  starving(): boolean;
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
const KIND_SCREEN = 3;
const KIND_IMAGE = 4;
const KIND_REQUEST = 5;
/** The size of an image, before it. */
const SIZE_BYTES = 4;
/** Longest run of drawing in one animation frame, ms: the page stays
 *  responsive while the player catches up. */
const SLICE_MS = 12;
/** Messages the viewer may have waiting, in a session followed live. */
const MAX_BACKLOG = 64;

/** How a replay ended: complete, or the code that stopped its reading. */
export interface Ending {
  complete: boolean;
  error: string | undefined;
}

/** The code of a failure of the feed: a code thrown as such, or the code
 *  of a refusal of the core. */
function failureCode(e: unknown): string {
  if (typeof e === "string") {
    return e;
  }
  if (typeof e === "object" && e !== null && "code" in e && typeof e.code === "string") {
    return e.code;
  }
  return "REC-E005";
}

export class Player {
  private feed: Feed;
  /** A window is being fetched. */
  private fetching = false;
  /** The feed failed: its code ends the replay. */
  private failure: string | null = null;
  /** Incremented at each restart: a window of an older feed is dropped. */
  private generation = 0;
  private source: ReplaySource;
  private screen: FreeableScreen;
  private surfaces: FreeableSurfaces;
  private viewer: RdpViewer;
  /** The pictures of a VNC recording, from its first one. */
  private screens: ScreenViewer | null = null;
  /** The images of an isolated browser, from its first one. */
  private pictures: Pictures<ImageBitmap> | null = null;
  /** Where to go without waiting, ms. */
  private goal = 0;
  /** The message read and not yet drawn: its time and kind. */
  private ahead: { time: number; kind: number } | null = null;
  /** Position in the recording, ms. */
  private position = 0;
  /** `performance.now()` at position 0, at the current speed. */
  private origin = 0;
  private speed = 1;
  /** Follows a session in progress (ADR-0045): every message is drawn as
   *  soon as it is read, whatever its time. */
  live = false;
  private readonly ticker = new Ticker(
    () => this.tick(),
    (callback) => requestAnimationFrame(callback),
    (handle) => cancelAnimationFrame(handle),
  );
  private ended: Ending | null = null;
  /** Called with the position at each animation frame, and at the end. */
  onProgress: (position: number) => void = () => {};
  onEnd: (ending: Ending) => void = () => {};
  /** Called with the journal line of each request, at its time. */
  onRequest: (line: Uint8Array, time: number) => void = () => {};

  private constructor(
    private readonly canvas: HTMLCanvasElement,
    private readonly openFeed: () => Feed,
    private readonly openSource: (first: Uint8Array) => ReplaySource,
    private readonly makeScreen: (width: number, height: number) => FreeableScreen,
    private readonly makeSurfaces: () => FreeableSurfaces,
    feed: Feed,
    first: Uint8Array,
  ) {
    this.feed = feed;
    [this.source, this.screen, this.surfaces, this.viewer] = this.start(first);
  }

  /** Opens the recording: its first window, its header read (rejects with
   *  the code of a refusal of the core, or `REC-E…`). */
  static async create(
    canvas: HTMLCanvasElement,
    openFeed: () => Feed,
    openSource: (first: Uint8Array) => ReplaySource,
    makeScreen: (width: number, height: number) => FreeableScreen,
    makeSurfaces: () => FreeableSurfaces,
  ): Promise<Player> {
    const feed = openFeed();
    try {
      const first = await feed.next();
      if (first === null) {
        throw "REC-E005";
      }
      return new Player(canvas, openFeed, openSource, makeScreen, makeSurfaces, feed, first);
    } catch (e) {
      feed.close();
      throw e;
    }
  }

  private start(first: Uint8Array): [ReplaySource, FreeableScreen, FreeableSurfaces, RdpViewer] {
    const source = this.openSource(first);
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
    return this.ticker.running;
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
    this.ticker.start();
  }

  /** Goes forward to `position` ms, drawing without waiting. */
  skipTo(position: number): void {
    this.goal = position;
  }

  pause(): void {
    this.ticker.stop();
  }

  /** Plays `speed` times faster (1, 2, 4, 8…). */
  setSpeed(speed: number): void {
    this.speed = speed;
    this.origin = performance.now() - this.position / speed;
  }

  /** Back to the beginning, paused: the recording is opened again from
   *  its first window (rejects with the code of a refusal). */
  async restart(): Promise<void> {
    this.pause();
    this.feed.close();
    this.generation += 1;
    this.fetching = false;
    this.failure = null;
    const generation = this.generation;
    const feed = this.openFeed();
    const first = await feed.next();
    if (generation !== this.generation) {
      feed.close();
      return;
    }
    if (first === null) {
      throw "REC-E005";
    }
    this.release();
    this.feed = feed;
    [this.source, this.screen, this.surfaces, this.viewer] = this.start(first);
    this.ahead = null;
    this.position = 0;
    this.goal = 0;
    this.ended = null;
    this.onProgress(0);
  }

  /** One animation frame of drawing; whether to go on. */
  private tick(): boolean {
    const target = this.live ? Infinity : Math.max(this.goal, (performance.now() - this.origin) * this.speed);
    const caughtUp = this.drawUntil(target, performance.now() + SLICE_MS);
    if (this.fetching) {
      // Waiting for the next window: the clock waits as well.
      this.origin = performance.now() - this.position / this.speed;
    } else if (caughtUp && !this.live) {
      this.position = target;
      if (target === this.goal) {
        // Reached: the clock goes on from there.
        this.origin = performance.now() - target / this.speed;
        this.goal = 0;
      }
    }
    this.onProgress(this.position);
    return this.ended === null;
  }

  /** Asks the feed for the next window, once at a time. */
  private refill(): void {
    if (this.fetching) {
      return;
    }
    this.fetching = true;
    const generation = this.generation;
    const source = this.source;
    this.feed
      .next()
      .then((bytes) => {
        if (generation !== this.generation) {
          return;
        }
        if (bytes === null) {
          source.endInput();
        } else {
          source.feed(bytes);
        }
      })
      .catch((e: unknown) => {
        if (generation !== this.generation) {
          return;
        }
        this.failure = failureCode(e);
        source.endInput();
      })
      .finally(() => {
        if (generation === this.generation) {
          this.fetching = false;
        }
      });
  }

  /** Draws the messages up to `target` ms, until `deadline`; whether it
   *  reached the target. */
  private drawUntil(target: number, deadline: number): boolean {
    for (;;) {
      if (this.ahead === null) {
        if (this.fetching) {
          return false;
        }
        if (!this.source.next()) {
          if (this.source.starving()) {
            this.refill();
            return false;
          }
          this.finish();
          return true;
        }
        this.ahead = { time: this.source.time(), kind: this.source.kind() };
      }
      if (this.ahead.time > target) {
        return true;
      }
      if (performance.now() > deadline) {
        this.position = this.ahead.time;
        return false;
      }
      if (this.live && this.viewer.backlog > MAX_BACKLOG) {
        return false;
      }
      const data = this.source.takeData();
      try {
        if (this.ahead.kind === KIND_EGFX) {
          this.viewer.egfx(data);
        } else if (this.ahead.kind === KIND_BITMAP) {
          this.viewer.bitmap(data);
        } else if (this.ahead.kind === KIND_SCREEN) {
          this.screens ??= new ScreenViewer(this.canvas);
          this.screens.picture(data);
        } else if (this.ahead.kind === KIND_IMAGE) {
          this.pictures ??= this.openPictures();
          this.pictures.show(data.subarray(SIZE_BYTES));
        } else if (this.ahead.kind === KIND_REQUEST) {
          this.onRequest(data, this.ahead.time);
        }
      } catch {
        // A message the viewer cannot draw: the recording goes on, as the
        // live session would have shown it.
      }
      this.position = this.ahead.time;
      this.ahead = null;
    }
  }

  private openPictures(): Pictures<ImageBitmap> {
    const { canvas } = this;
    return new Pictures(
      (data) => createImageBitmap(new Blob([data as BlobPart], { type: "image/jpeg" })),
      (picture) => {
        if (canvas.width !== picture.width || canvas.height !== picture.height) {
          canvas.width = picture.width;
          canvas.height = picture.height;
        }
        canvas.getContext("2d")?.drawImage(picture, 0, 0);
      },
      () => {
        // An image that cannot be read: the recording goes on with the next.
        this.pictures = null;
      },
    );
  }

  private finish(): void {
    if (this.ended !== null) {
      return;
    }
    this.ended =
      this.failure === null
        ? { complete: this.source.complete(), error: this.source.error() }
        : { complete: false, error: this.failure };
    this.pause();
    this.onEnd(this.ended);
  }

  private release(): void {
    this.screens?.close();
    this.screens = null;
    this.pictures?.stop();
    this.pictures = null;
    this.viewer.close();
    this.screen.free();
    this.surfaces.free();
    this.source.free();
  }

  close(): void {
    this.pause();
    this.feed.close();
    this.generation += 1;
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
