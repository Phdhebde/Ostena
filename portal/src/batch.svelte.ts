// The same change for several people or things: one request each, so that
// the core decides and audits every one of them. What is refused does not
// stop the others, and is told by name at the end.
import { ApiError, needsFreshAuthentication } from "./api";

export interface Refused<T> {
  item: T;
  code: string;
}

export class Batch<T> {
  running = $state(false);
  total = $state(0);
  /** Tried so far. */
  tried = $state(0);
  done = $state.raw<T[]>([]);
  refused = $state.raw<Refused<T>[]>([]);
  /** Waiting for a recent authentication, then goes on. */
  pending = $state(false);
  #queue: T[] = [];
  #one: ((item: T) => Promise<void>) | null = null;
  #after: () => void = () => undefined;
  readonly #failed: (e: unknown) => string | null;

  constructor(failed: (e: unknown) => string | null) {
    this.#failed = failed;
  }

  /** Runs `one` for each of `items`, then `after`. */
  async run(items: readonly T[], one: (item: T) => Promise<void>, after: () => void): Promise<void> {
    if (this.running) {
      return;
    }
    this.#queue = [...items];
    this.#one = one;
    this.#after = after;
    this.total = items.length;
    this.tried = 0;
    this.done = [];
    this.refused = [];
    this.running = true;
    await this.#goOn();
  }

  async #goOn(): Promise<void> {
    for (let item = this.#queue[0]; item !== undefined; item = this.#queue[0]) {
      try {
        await this.#one?.(item);
        this.done = [...this.done, item];
      } catch (e) {
        if (needsFreshAuthentication(e)) {
          // The same one again, once the identity is confirmed.
          this.pending = true;
          return;
        }
        const code = e instanceof ApiError ? e.code : this.#failed(e);
        if (code === null) {
          // The session is over: the page leaves.
          this.running = false;
          return;
        }
        this.refused = [...this.refused, { item, code }];
      }
      this.#queue.shift();
      this.tried += 1;
    }
    this.running = false;
    this.#after();
  }

  async confirmed(): Promise<void> {
    this.pending = false;
    await this.#goOn();
  }

  /** Leaves the rest as it is; what is done stays done. */
  stop(): void {
    this.pending = false;
    this.#queue = [];
    if (this.running) {
      this.running = false;
      this.#after();
    }
  }
}
