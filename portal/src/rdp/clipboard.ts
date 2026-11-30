// The clipboard of an RDP session in the portal (ADR-0019, section 11):
// text only, and only in the directions the gateway announced in its
// HelloAck, which are those of the right. Without a direction, the
// browser's Clipboard API is never called for it: nothing is read from
// the user's clipboard, nothing is written to it.
//
// The gateway checks the right again and bounds the size; it logs every
// transfer (size, SHA-256, direction), never the text.

/** What the clipboard needs from the protocol core (Client). */
export interface ClipboardLink {
  /** The functions announced by the gateway (bits below). */
  functions(): number;
  /** Queues the text pasted towards the target. */
  clipboardText(text: string): void;
  /** The last text copied on the target, once. */
  takeClipboard(): string | undefined;
}

/** The function bits of the HelloAck (ostena-frame v2). */
export const CLIPBOARD_TO_TARGET = 1;
export const CLIPBOARD_FROM_TARGET = 2;

/** Longest text, in UTF-8 bytes (the agent applies its own bound). */
export const MAX_CLIPBOARD = 256 * 1024;

export class RdpClipboard {
  /** A copy on the target not yet written (the page had no focus). */
  private waiting: string | undefined;

  constructor(
    private readonly link: ClipboardLink,
    private readonly clipboard: Clipboard | undefined = globalThis.navigator?.clipboard,
  ) {}

  private allowed(bit: number): boolean {
    return this.clipboard !== undefined && (this.link.functions() & bit) !== 0;
  }

  /** Whether the right lets the user paste towards the target. */
  get canPaste(): boolean {
    return this.allowed(CLIPBOARD_TO_TARGET);
  }

  /** Whether the right lets a copy on the target reach the user. */
  get canCopy(): boolean {
    return this.allowed(CLIPBOARD_FROM_TARGET);
  }

  /** Sends the user's clipboard to the target; to call on a user gesture
   *  (paste shortcut, focus of the screen). Returns whether text left. */
  async paste(): Promise<boolean> {
    if (!this.canPaste || this.clipboard === undefined) {
      return false;
    }
    let text: string;
    try {
      text = await this.clipboard.readText();
    } catch {
      // Permission refused by the user or the browser.
      return false;
    }
    if (text.length === 0 || new TextEncoder().encode(text).byteLength > MAX_CLIPBOARD) {
      return false;
    }
    this.link.clipboardText(text);
    return true;
  }

  /** To call after a ClipboardText frame: writes the copy of the target
   *  to the user's clipboard. */
  async received(): Promise<void> {
    const text = this.link.takeClipboard();
    if (text === undefined || !this.canCopy) {
      return;
    }
    this.waiting = text;
    await this.flush();
  }

  /** Writes a copy kept while the page had no focus; to call on focus. */
  async flush(): Promise<void> {
    if (this.waiting === undefined || this.clipboard === undefined) {
      return;
    }
    const text = this.waiting;
    try {
      await this.clipboard.writeText(text);
      if (this.waiting === text) {
        this.waiting = undefined;
      }
    } catch {
      // No focus: kept for the next one.
    }
  }
}
