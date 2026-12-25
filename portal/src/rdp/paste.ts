// A paste shortcut in a desktop: the text of the user's clipboard must
// reach the target before the keys, or these paste the text before. The
// browser gives the text later, and a large one takes time to leave: the
// keys pressed meanwhile wait behind it, in order.

/** What the wait needs to know. */
export interface Pasting {
  /** Whether the right lets the user paste: nothing waits without it. */
  canPaste: () => boolean;
  /** Reads the clipboard and queues its text. */
  paste: () => Promise<unknown>;
  /** Whether the text still waits to leave. */
  isLeaving: () => boolean;
}

/** Between two looks at what leaves. */
const LOOK_MS = 10;

export class KeysAfterPaste {
  private waiting: (() => void)[] | null = null;
  private readonly pasting: Pasting;

  constructor(pasting: Pasting) {
    this.pasting = pasting;
  }

  /** Runs `action`, after the paste under way if there is one. */
  run(action: () => void) {
    if (this.waiting === null) {
      action();
    } else {
      this.waiting.push(action);
    }
  }

  /** Pastes; what is run from now on waits for the text to have left. */
  async paste(): Promise<void> {
    if (this.waiting !== null || !this.pasting.canPaste()) {
      return;
    }
    const waiting: (() => void)[] = [];
    this.waiting = waiting;
    try {
      await this.pasting.paste();
      while (this.pasting.isLeaving()) {
        await new Promise((resolve) => setTimeout(resolve, LOOK_MS));
      }
    } finally {
      this.waiting = null;
      for (const action of waiting) {
        action();
      }
    }
  }
}
