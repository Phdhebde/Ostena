// Languages of the portal (ADR-0020, § 5): French by default, English. No
// i18n library: typed catalogues, and Intl for plurals and dates. The
// choice is a local preference ("ostena.lang", applied by theme.js before
// the first paint), otherwise the language of the browser.
import { en } from "./locales/en";
import { fr } from "./locales/fr";
import type { Key } from "./locales/fr";

export type { Key };
export type Lang = "fr" | "en";
export const LANGS: readonly Lang[] = ["fr", "en"];

const CATALOGUES: Record<Lang, Record<Key, string>> = { fr, en };
const STORED = "ostena.lang";

function initial(): Lang {
  const forced = document.documentElement.lang;
  if (forced === "en" || forced === "fr") {
    // theme.js copied the stored choice.
    try {
      if (window.localStorage.getItem(STORED) === forced) {
        return forced;
      }
    } catch {
      // Storage refused: the browser decides below.
    }
  }
  for (const tag of navigator.languages ?? []) {
    const base = tag.toLowerCase().split("-")[0];
    if (base === "fr" || base === "en") {
      return base;
    }
  }
  return "fr";
}

const state = $state<{ lang: Lang }>({ lang: initial() });
document.documentElement.lang = state.lang;

/** The current language. */
export function lang(): Lang {
  return state.lang;
}

/** Changes the language, remembered in this browser. */
export function setLang(next: Lang) {
  state.lang = next;
  document.documentElement.lang = next;
  try {
    window.localStorage.setItem(STORED, next);
  } catch {
    // Storage refused: the choice holds for this page only.
  }
}

/** The text of `key` in the current language, `{name}` replaced. */
export function t(key: Key, params: Record<string, string | number> = {}): string {
  const text = CATALOGUES[state.lang][key];
  return text.replace(/\{([a-z]+)\}/g, (whole, name: string) =>
    name in params ? String(params[name]) : whole,
  );
}

/** The message of a refusal code; the code is always shown next to it. */
export function refusalMessage(code: string): string {
  const key = `refusal.${code}`;
  return key in fr ? t(key as Key) : t("refusal.default");
}

/** Why a terminal session ended (Close reason of ADR-0006, 0: lost). */
export function endingMessage(reason: number): string {
  const key = `ending.${reason}`;
  return key in fr ? t(key as Key) : t("ending.1");
}

/** A Unix time as a date and time of the current language. */
export function formatDate(unix: number): string {
  return new Intl.DateTimeFormat(state.lang === "fr" ? "fr-FR" : "en-GB", {
    dateStyle: "short",
    timeStyle: "short",
  }).format(new Date(unix * 1000));
}
