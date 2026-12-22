import { detectLayout, isLayout } from "./rdp/layouts";

// The theme of the portal (ADR-0020, § 5): the system decides
// (prefers-color-scheme) unless the user forces light or dark, a local
// preference applied by theme.js before the first paint.
export type Theme = "system" | "light" | "dark";
const STORED = "ostena.theme";

function initial(): Theme {
  const forced = document.documentElement.dataset["theme"];
  return forced === "light" || forced === "dark" ? forced : "system";
}

const state = $state<{ theme: Theme }>({ theme: initial() });

/** The theme chosen. */
export function theme(): Theme {
  return state.theme;
}

/** Forces a theme, or gives the choice back to the system. */
export function setTheme(next: Theme) {
  state.theme = next;
  const root = document.documentElement;
  try {
    if (next === "system") {
      delete root.dataset["theme"];
      window.localStorage.removeItem(STORED);
    } else {
      root.dataset["theme"] = next;
      window.localStorage.setItem(STORED, next);
    }
  } catch {
    // Storage refused: the choice holds for this page only.
  }
}

// The screen reader mode of the terminal: a local preference.
const READER = "ostena.screen-reader";

function storedReader(): boolean {
  try {
    return window.localStorage.getItem(READER) === "1";
  } catch {
    return false;
  }
}

const reader = $state<{ on: boolean }>({ on: storedReader() });

/** Whether the terminals speak to a screen reader. */
export function screenReader(): boolean {
  return reader.on;
}

export function setScreenReader(on: boolean) {
  reader.on = on;
  try {
    window.localStorage.setItem(READER, on ? "1" : "0");
  } catch {
    // Storage refused: the choice holds for this page only.
  }
}

// The keyboard layout of the RDP desktops: found by the portal unless the
// user chose one, kept in this browser only.
const KEYBOARD = "ostena.keyboard";

function storedKeyboard(): number | null {
  try {
    const stored = window.localStorage.getItem(KEYBOARD);
    const value = stored === null ? Number.NaN : Number(stored);
    return isLayout(value) ? value : null;
  } catch {
    return null;
  }
}

const keyboard = $state<{ layout: number | null }>({ layout: storedKeyboard() });

/** The layout chosen by the user, or `null`: found by the portal. */
export function keyboardChoice(): number | null {
  return keyboard.layout;
}

export function setKeyboardChoice(layout: number | null) {
  keyboard.layout = layout;
  try {
    if (layout === null) {
      window.localStorage.removeItem(KEYBOARD);
    } else {
      window.localStorage.setItem(KEYBOARD, String(layout));
    }
  } catch {
    // Storage refused: the choice holds for this page only.
  }
}

/** The layout to announce to a target now. */
export async function keyboardLayout(): Promise<number> {
  return keyboard.layout ?? (await detectLayout());
}
