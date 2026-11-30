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
  // The terminal follows the theme (terminal.ts listens).
  window.dispatchEvent(new Event("ostena-theme"));
}
