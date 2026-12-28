// Languages of the portal (ADR-0020, § 5): French by default, English. No
// i18n library: typed catalogues, and Intl for plurals and dates. The
// choice is a local preference ("ostena.lang", applied by theme.js before
// the first paint), otherwise the language of the browser.
import { en } from "./locales/en";
import { fr } from "./locales/fr";
import type { AdminKey } from "./locales/admin.fr";
import type { Key as BaseKey } from "./locales/fr";

/** Every text: those of the administration come with its pages. */
export type Key = BaseKey | AdminKey;
export type Lang = "fr" | "en";
export const LANGS: readonly Lang[] = ["fr", "en"];

/** The catalogues, by language; `locales/admin.ts` adds its own. */
const texts: Record<Lang, Record<string, string>> = { fr: { ...fr }, en: { ...en } };

/** Adds the texts of pages loaded apart, before they show anything. */
export function addTexts(french: Record<string, string>, english: Record<string, string>) {
  Object.assign(texts.fr, french);
  Object.assign(texts.en, english);
}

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

/** French punctuation stays with its word: its space does not break. */
const unbroken = (text: string) => text.replace(/ (?=[?!:;»])|(?<=«) /g, "\u00a0");

/** The text of `key` in the current language, `{name}` replaced. */
export function t(key: Key, params: Record<string, string | number> = {}): string {
  const text = state.lang === "fr" ? unbroken(texts.fr[key] ?? key) : (texts.en[key] ?? key);
  return text.replace(/\{([a-z]+)\}/g, (whole, name: string) =>
    name in params ? String(params[name]) : whole,
  );
}

/** Whether there is a text of this name: for the names the core writes. */
export const hasText = (key: string): boolean => key in texts.fr;

/** The text of a number of things: `key.one` or `key.other`, as the
 *  language counts. */
export function counted(key: string, count: number, params: Record<string, string | number> = {}): string {
  const one = new Intl.PluralRules(state.lang).select(count) === "one";
  return t(`${key}.${one ? "one" : "other"}` as Key, { ...params, count: formatCount(count) });
}

/** A number of things: its thousands apart. */
export const formatCount = (n: number): string => new Intl.NumberFormat(locale()).format(n);

/** The message of a refusal code, for the field at fault if there is one of
 *  its own; the code is always shown next to it. */
export function refusalMessage(code: string, field: string | null = null): string {
  const own = `refusal.${code}.${field}`;
  if (field !== null && own in texts.fr) {
    return t(own as Key);
  }
  const key = `refusal.${code}`;
  return key in texts.fr ? t(key as Key) : t("refusal.default");
}

/** Why a terminal session ended (Close reason of ADR-0006, 0: lost). */
export function endingMessage(reason: number): string {
  const key = `ending.${reason}`;
  return key in texts.fr ? t(key as Key) : t("ending.1");
}

const locale = () => (state.lang === "fr" ? "fr-FR" : "en-GB");
const dayOf = (date: Date) => new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();

/** The days between now and `unix`: 0 today, 1 tomorrow, -1 yesterday. */
export function daysFromToday(unix: number): number {
  return Math.round((dayOf(new Date(unix * 1000)) - dayOf(new Date())) / 86_400_000);
}

/** The time of a Unix time, hours and minutes. */
export function formatTime(unix: number): string {
  return new Intl.DateTimeFormat(locale(), { hour: "2-digit", minute: "2-digit" }).format(new Date(unix * 1000));
}

/** The day of a Unix time, in words. */
export function formatDay(unix: number): string {
  const days = daysFromToday(unix);
  if (days === 0 || days === -1) {
    return t(days === 0 ? "day.today" : "day.yesterday");
  }
  return new Intl.DateTimeFormat(locale(), { weekday: "long", day: "numeric", month: "long" }).format(
    new Date(unix * 1000),
  );
}

/** When something happens, as short as the day allows. */
export function formatWhen(unix: number): string {
  const days = daysFromToday(unix);
  const time = formatTime(unix);
  if (days === 0) {
    return t("when.today", { time });
  }
  if (days === 1) {
    return t("when.tomorrow", { time });
  }
  if (days === -1) {
    return t("when.yesterday", { time });
  }
  const day = new Intl.DateTimeFormat(locale(), { day: "numeric", month: "long" }).format(new Date(unix * 1000));
  return t("when.date", { day, time });
}

/** The date of a Unix time, with its year. */
export function formatDate(unix: number): string {
  return new Intl.DateTimeFormat(locale(), { day: "numeric", month: "long", year: "numeric" }).format(
    new Date(unix * 1000),
  );
}

/** A length of time, in hours and minutes (at least one minute). */
export function formatDuration(secs: number): string {
  const minutes = Math.max(1, Math.round(secs / 60));
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  if (hours === 0) {
    return t("duration.minutes", { count: rest });
  }
  return rest === 0 ? t("duration.hours", { count: hours }) : t("duration.both", { hours, minutes: rest });
}

/** The text of `key` around `{target}`, which the page shows apart. */
export function around(key: Key, params: Record<string, string | number> = {}): [string, string] {
  const [before = "", after = ""] = t(key, params).split("{target}");
  return [before, after];
}
