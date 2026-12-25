// The player of the SSH transcripts (ADR-0016) in the portal. The
// transcript is read as it comes (CastReader), from a feed of byte chunks;
// its events are written at their time into a terminal that only shows
// bytes (no input, no links, no clipboard): the escape sequences of the
// session act there as they did in the session, and nowhere else.
//
// Memory stays bounded whatever the length of the transcript: the player
// asks the feed for its next chunk only when the events already read are
// nearly all played. To go back, it starts again from the beginning.

import { CastReader } from "./cast.ts";
import type { CastEvent, CastHeader } from "./cast.ts";
import type { Ending } from "./rdp/replay.ts";
import { Ticker } from "./rdp/ticker.ts";

/** Bytes a terminal may have left to write, in a session followed live. */
const MAX_UNWRITTEN = 1 << 20;

/** A source of the transcript's bytes, chunk after chunk; `null` once the
 *  file is over. Each `open` starts again from the beginning. */
export interface Feed {
  next(): Promise<Uint8Array | null>;
  close(): void;
}

/** What the player needs of the terminal. */
export interface CastScreen {
  write(data: string): void;
  resize(cols: number, rows: number): void;
  reset(): void;
  /** Characters written and not yet shown, if the screen counts them. */
  unwritten?(): number;
}

/** A marker of the transcript (end of the shell, file transfer…). */
export interface Marker {
  at: number;
  label: string;
}

/** Below this many events read ahead, the next chunk is asked for. */
const LOW_WATER = 256;
/** Longest run of writing in one animation frame, ms. */
const SLICE_MS = 12;

export interface CastClock {
  now(): number;
  schedule(callback: () => void): number;
  cancel(handle: number): void;
}

const browserClock: CastClock = {
  now: () => performance.now(),
  schedule: (callback) => requestAnimationFrame(callback),
  cancel: (handle) => cancelAnimationFrame(handle),
};

export class CastPlayer {
  private feed: Feed;
  private reader = new CastReader();
  private queue: CastEvent[] = [];
  private head = 0;
  private exhausted = false;
  private fetching: Promise<void> | null = null;
  private failure: string | null = null;
  /** Incremented at each restart: a chunk of an older feed is dropped. */
  private generation = 0;
  private position = 0;
  private origin = 0;
  private speed = 1;
  /** Everything before this position is written at once ([`skipTo`]). */
  private skip = 0;
  private ended: Ending | null = null;
  private readonly ticker: Ticker;
  /** Follows a session in progress (ADR-0045): every event is shown as
   *  soon as it is read, whatever its time. */
  live = false;
  /** Called with the position at each animation frame, and at the end. */
  onProgress: (position: number) => void = () => {};
  onEnd: (ending: Ending) => void = () => {};
  onMarker: (marker: Marker) => void = () => {};

  private readonly screen: CastScreen;
  private readonly open: () => Feed;
  /** Whether the core sealed the transcript as complete. */
  private readonly complete: boolean;
  private readonly clock: CastClock;

  private constructor(
    screen: CastScreen,
    open: () => Feed,
    complete: boolean,
    clock: CastClock,
    first: Feed,
  ) {
    this.screen = screen;
    this.open = open;
    this.complete = complete;
    this.clock = clock;
    this.feed = first;
    this.ticker = new Ticker(
      () => this.tick(),
      (c) => clock.schedule(c),
      (h) => clock.cancel(h),
    );
  }

  /** Opens the transcript and reads its header (rejects with `REC-E001`
   *  if it is not one); the terminal takes its size. */
  static async start(
    screen: CastScreen,
    open: () => Feed,
    complete: boolean,
    clock: CastClock = browserClock,
  ): Promise<CastPlayer> {
    const player = new CastPlayer(screen, open, complete, clock, open());
    try {
      while (player.reader.header === null && !player.exhausted) {
        await player.fill();
        if (player.failure !== null) {
          throw player.failure;
        }
      }
    } catch (e) {
      player.feed.close();
      throw e;
    }
    const header = player.reader.header;
    if (header === null) {
      player.feed.close();
      throw "REC-E001";
    }
    screen.reset();
    screen.resize(header.width, header.height);
    return player;
  }

  get header(): CastHeader | null {
    return this.reader.header;
  }

  /** Lines of the transcript that could not be read. */
  get unreadable(): number {
    return this.reader.unreadable;
  }

  get playing(): boolean {
    return this.ticker.running;
  }

  play(): void {
    if (this.playing || this.ended !== null) {
      return;
    }
    this.origin = this.clock.now() - this.position / this.speed;
    this.ticker.start();
  }

  pause(): void {
    this.ticker.stop();
  }

  setSpeed(speed: number): void {
    this.speed = speed;
    this.origin = this.clock.now() - this.position / speed;
  }

  /** Goes forward to `at` ms: what the terminal showed until then is
   *  written as fast as it can show it, then the replay takes its speed
   *  back. Nothing goes backwards: see `restart`. */
  skipTo(at: number): void {
    this.skip = Math.max(0, at);
  }

  /** Back to the beginning, paused. */
  restart(): void {
    this.pause();
    this.skip = 0;
    this.feed.close();
    this.generation += 1;
    this.feed = this.open();
    this.reader = new CastReader();
    this.queue = [];
    this.head = 0;
    this.exhausted = false;
    this.fetching = null;
    this.failure = null;
    this.position = 0;
    this.ended = null;
    this.screen.reset();
    this.onProgress(0);
  }

  close(): void {
    this.pause();
    this.feed.close();
    this.generation += 1;
  }

  /** Reads the next chunk into the queue. */
  private fill(): Promise<void> {
    if (this.fetching !== null) {
      return this.fetching;
    }
    const generation = this.generation;
    const feed = this.feed;
    this.fetching = (async () => {
      try {
        const chunk = await feed.next();
        if (generation !== this.generation) {
          return;
        }
        const events =
          chunk === null ? this.reader.push(new Uint8Array(0), true) : this.reader.push(chunk);
        if (chunk === null) {
          this.exhausted = true;
        }
        if (this.head > 0) {
          this.queue = this.queue.slice(this.head);
          this.head = 0;
        }
        for (const e of events) {
          this.queue.push(e);
        }
      } catch (e) {
        if (generation !== this.generation) {
          return;
        }
        this.failure = failureCode(e);
        this.exhausted = true;
      } finally {
        if (generation === this.generation) {
          this.fetching = null;
        }
      }
    })();
    return this.fetching;
  }

  private tick(): boolean {
    const now = this.clock.now();
    const skipping = this.position < this.skip;
    const target = this.live ? Infinity : skipping ? this.skip : (now - this.origin) * this.speed;
    const deadline = now + SLICE_MS;
    let out = "";
    if ((this.live || skipping) && (this.screen.unwritten?.() ?? 0) > MAX_UNWRITTEN) {
      // A long past to go through: the terminal first shows what it has.
      return true;
    }
    for (;;) {
      if (this.queue.length - this.head < LOW_WATER && !this.exhausted) {
        void this.fill();
      }
      const event = this.queue[this.head];
      if (event === undefined) {
        if (this.exhausted && this.fetching === null) {
          this.flush(out);
          this.finish();
          return false;
        }
        // Waiting for the feed: the clock waits as well.
        this.flush(out);
        this.origin = this.clock.now() - this.position / this.speed;
        this.onProgress(this.position);
        return true;
      }
      if (event.at > target) {
        this.position = target;
        if (skipping) {
          this.origin = this.clock.now() - this.position / this.speed;
        }
        break;
      }
      if (this.clock.now() > deadline) {
        this.position = event.at;
        this.origin = this.clock.now() - this.position / this.speed;
        break;
      }
      this.head += 1;
      this.position = event.at;
      if (event.kind === "output") {
        out += event.data;
      } else {
        out = this.flush(out);
        if (event.kind === "resize") {
          this.screen.resize(event.cols, event.rows);
        } else {
          this.onMarker({ at: event.at, label: event.label });
        }
      }
    }
    this.flush(out);
    this.onProgress(this.position);
    return true;
  }

  private flush(out: string): string {
    if (out !== "") {
      this.screen.write(out);
    }
    return "";
  }

  private finish(): void {
    if (this.ended !== null) {
      return;
    }
    const error = this.failure ?? (this.complete ? undefined : "REC-E005");
    this.ended = { complete: this.complete && this.failure === null, error };
    this.pause();
    this.onProgress(this.position);
    this.onEnd(this.ended);
  }
}

/** The code of a failure of the feed: a code thrown as such, or the code
 *  of a refusal of the core; `REC-E005` (cut) otherwise. */
function failureCode(e: unknown): string {
  if (typeof e === "string") {
    return e;
  }
  if (typeof e === "object" && e !== null && "code" in e && typeof e.code === "string") {
    return e.code;
  }
  return "REC-E005";
}

/** A window of a recording and the position of the next (`null` after
 *  the last). */
export interface FetchedWindow {
  bytes: Uint8Array;
  next: string | null;
}

/** A feed of a recording read window after window from the core (plan M3,
 *  PR 14b): one window is asked for at a time, when the player needs it;
 *  the first position is `first`. A refusal of the core (its code) stops
 *  the feed. */
export function windowFeed(
  fetchWindow: (from: string) => Promise<FetchedWindow>,
  first = "0.0",
): Feed {
  let from: string | null = first;
  let closed = false;
  return {
    next: async () => {
      if (from === null || closed) {
        return null;
      }
      const window = await fetchWindow(from);
      from = window.next;
      return window.bytes;
    },
    close: () => {
      closed = true;
    },
  };
}

/** Windows of this size or more: the past is still being read. */
const CATCHING_UP = 256 * 1024;

/** A feed of a session in progress (ADR-0045): the core answers with what
 *  was recorded since the last window, or with nothing after a wait. The
 *  empty windows stay here; `onCaughtUp` says when the past is read. */
export function liveFeed(
  fetchWindow: (from: string) => Promise<FetchedWindow>,
  onCaughtUp: () => void,
  first = "0.0",
): Feed {
  const feed = windowFeed(fetchWindow, first);
  return {
    next: async () => {
      for (;;) {
        const bytes = await feed.next();
        if (bytes === null || bytes.length < CATCHING_UP) {
          onCaughtUp();
        }
        if (bytes === null || bytes.length > 0) {
          return bytes;
        }
      }
    },
    close: () => feed.close(),
  };
}

/** A feed of bytes already in memory, in chunks of `size` (default 1 MiB). */
export function bytesFeed(bytes: Uint8Array, size = 1 << 20): Feed {
  let at = 0;
  return {
    next: () => {
      if (at >= bytes.length) {
        return Promise.resolve(null);
      }
      const chunk = bytes.subarray(at, at + size);
      at += size;
      return Promise.resolve(chunk);
    },
    close: () => {},
  };
}
