// The keys of a VNC session (ADR-0029, section 9): RFB carries X keysyms
// (RFC 6143, § 7.5.4), the symbol of the key, not its position. A
// printable character is its keysym: Latin-1 as itself, any other Unicode
// character as 0x01000000 + its code point; named keys from a table, the
// modifiers by their position (KeyboardEvent.code). The release sends the
// keysym of the press, whatever the modifiers became meanwhile. No import:
// tested by node --test.

const NAMED: Record<string, number> = {
  Backspace: 0xff08,
  Tab: 0xff09,
  Enter: 0xff0d,
  Pause: 0xff13,
  ScrollLock: 0xff14,
  Escape: 0xff1b,
  Home: 0xff50,
  ArrowLeft: 0xff51,
  ArrowUp: 0xff52,
  ArrowRight: 0xff53,
  ArrowDown: 0xff54,
  PageUp: 0xff55,
  PageDown: 0xff56,
  End: 0xff57,
  PrintScreen: 0xff61,
  Insert: 0xff63,
  ContextMenu: 0xff67,
  NumLock: 0xff7f,
  CapsLock: 0xffe5,
  Delete: 0xffff,
  AltGraph: 0xfe03,
};

/** The modifiers, by position. */
const MODIFIERS: Record<string, number> = {
  ShiftLeft: 0xffe1,
  ShiftRight: 0xffe2,
  ControlLeft: 0xffe3,
  ControlRight: 0xffe4,
  AltLeft: 0xffe9,
  AltRight: 0xffea,
  MetaLeft: 0xffeb,
  MetaRight: 0xffec,
};

/** The keysym of a key pressed (`key` and `code` of a KeyboardEvent), or
 *  undefined for a key without one (dead key, unidentified). */
export function keysym(key: string, code: string): number | undefined {
  const modifier = MODIFIERS[code];
  if (modifier !== undefined) {
    // AltGr sends AltGraph on most layouts: the third level of the target.
    return key === "AltGraph" ? NAMED.AltGraph : modifier;
  }
  const named = NAMED[key];
  if (named !== undefined) {
    return named;
  }
  const f = /^F([1-9]|1[0-9]|2[0-4])$/.exec(key);
  if (f !== null) {
    return 0xffbe + Number(f[1]) - 1;
  }
  const points = [...key];
  if (points.length !== 1) {
    return undefined;
  }
  const point = key.codePointAt(0) ?? 0;
  if (point < 0x20 || (point >= 0x7f && point < 0xa0)) {
    return undefined;
  }
  return point <= 0xff ? point : 0x01000000 + point;
}

/** The keys held: the keysym of each press, by position, for its
 *  release and for the release of everything when the focus leaves. */
export class HeldKeys {
  private readonly held = new Map<string, number>();

  /** The keysym to send for this event, undefined to send nothing. */
  event(type: "keydown" | "keyup", key: string, code: string): number | undefined {
    if (type === "keydown") {
      const sym = this.held.get(code) ?? keysym(key, code);
      if (sym !== undefined) {
        this.held.set(code, sym);
      }
      return sym;
    }
    const sym = this.held.get(code);
    this.held.delete(code);
    return sym;
  }

  /** Every keysym still held, forgotten. */
  releaseAll(): number[] {
    const all = [...this.held.values()];
    this.held.clear();
    return all;
  }
}
