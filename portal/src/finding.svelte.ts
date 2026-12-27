// A field that searches as someone types (ADR-0058).
import type { Choice, Find } from "./choices";
import { PAUSE } from "./listing.svelte";

export class Finding<T extends Choice> {
  search = $state("");
  /** `null` until the first answer. */
  found = $state.raw<T[] | null>(null);
  more = $state(false);
  error = $state<string | null>(null);
  #asked = 0;
  #timer: number | undefined;
  readonly #find: () => Find<T>;
  readonly #failed: (e: unknown) => string | null;

  constructor(find: () => Find<T>, failed: (e: unknown) => string | null) {
    this.#find = find;
    this.#failed = failed;
  }

  async load(): Promise<void> {
    this.#asked += 1;
    const mine = this.#asked;
    try {
      const answer = await this.#find()(this.search);
      if (mine === this.#asked) {
        this.found = answer.choices;
        this.more = answer.more;
        this.error = null;
      }
    } catch (e) {
      if (mine === this.#asked) {
        this.error = this.#failed(e);
      }
    }
  }
  typed(): void {
    window.clearTimeout(this.#timer);
    this.#timer = window.setTimeout(() => void this.load(), PAUSE);
  }
  stop(): void {
    window.clearTimeout(this.#timer);
    this.#asked += 1;
  }
}
