// The changes of an administration page (ADR-0052): one at a time, the
// identity confirmed again when the core asks for it (WEB-E007), an advice
// told before it is gone against, the refusal next to what it is about.
import { tick } from "svelte";
import { ApiError, needsFreshAuthentication } from "./api";
import { isAdvice } from "./people";

/** A change; `despite` once the person has read the advice and goes on. */
export type Change = (despite: boolean) => Promise<void>;

export class Changes {
  busy = $state(false);
  error = $state<string | null>(null);
  /** The field at fault, when the core names it. */
  field = $state<string | null>(null);
  /** What the page announces. */
  done = $state("");
  /** The advice waiting for an answer. */
  advice = $state.raw<{ code: string; change: Change } | null>(null);
  /** The change waiting for a recent authentication. */
  pending = $state.raw<{ change: Change; despite: boolean } | null>(null);
  readonly #failed: (e: unknown) => string | null;

  constructor(failed: (e: unknown) => string | null) {
    this.#failed = failed;
  }

  /** Runs `change`; whether it is done. */
  async run(change: Change, despite = false): Promise<boolean> {
    if (this.busy) {
      return false;
    }
    this.busy = true;
    this.error = null;
    this.field = null;
    this.done = "";
    this.advice = null;
    try {
      await change(despite);
      return true;
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        this.pending = { change, despite };
      } else if (e instanceof ApiError && !despite && isAdvice(e.code)) {
        this.advice = { code: e.code, change };
      } else {
        this.error = this.#failed(e);
        this.field = e instanceof ApiError ? e.field : null;
        // The field to correct, ready to be corrected.
        await tick();
        document.querySelector<HTMLElement>('main [aria-invalid="true"]')?.focus();
      }
      return false;
    } finally {
      this.busy = false;
    }
  }

  /** The person read the advice, and goes on. */
  async goOn(): Promise<void> {
    if (this.advice !== null) {
      await this.run(this.advice.change, true);
    }
  }

  /** The identity is confirmed: the change is tried again, once. */
  async confirmed(): Promise<void> {
    const waiting = this.pending;
    this.pending = null;
    if (waiting !== null) {
      await this.run(waiting.change, waiting.despite);
    }
  }

  wrong(field: string): "true" | undefined {
    return this.field === field ? "true" : undefined;
  }
}
