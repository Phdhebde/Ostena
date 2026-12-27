// A long list that the core holds (ADR-0058): the page shows a part of it,
// searched and cut there. Only the answer to the last question counts.
import type { Part } from "./api";
import { SIZES, pagesIn } from "./pages";

/** While someone types, the core is asked once they pause. */
export const PAUSE = 250;

export class Listing<T> {
  search = $state("");
  /** From 1. */
  page = $state(1);
  size = $state(SIZES[0] ?? 25);
  /** `null` until the first answer. */
  items = $state.raw<T[] | null>(null);
  /** Those the search finds, on every page. */
  total = $state(0);
  error = $state<string | null>(null);
  #asked = 0;
  #timer: number | undefined;
  readonly #read: (part: Part) => Promise<{ items: T[]; total: number }>;
  readonly #failed: (e: unknown) => string | null;

  constructor(read: (part: Part) => Promise<{ items: T[]; total: number }>, failed: (e: unknown) => string | null) {
    this.#read = read;
    this.#failed = failed;
  }

  async load(): Promise<void> {
    this.#asked += 1;
    const mine = this.#asked;
    try {
      const answer = await this.#read({ search: this.search, offset: (this.page - 1) * this.size, limit: this.size });
      if (mine !== this.#asked) {
        return;
      }
      if (answer.items.length === 0 && this.page > 1) {
        // Fewer than before: the last page there is.
        this.page = Math.min(this.page - 1, pagesIn(answer.total, this.size));
        await this.load();
        return;
      }
      this.items = answer.items;
      this.total = answer.total;
      this.error = null;
    } catch (e) {
      if (mine === this.#asked) {
        this.error = this.#failed(e);
      }
    }
  }

  /** Something else is asked: from the first page. */
  async restart(): Promise<void> {
    this.page = 1;
    await this.load();
  }
  /** The search changed. */
  typed(): void {
    window.clearTimeout(this.#timer);
    this.#timer = window.setTimeout(() => void this.restart(), PAUSE);
  }
  turn(page: number): void {
    this.page = page;
    void this.load();
  }
  resize(size: number): void {
    this.size = size;
    void this.restart();
  }
  /** The page leaves. */
  stop(): void {
    window.clearTimeout(this.#timer);
    this.#asked += 1;
  }
}
