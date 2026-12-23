// The keyboard layouts of the RDP desktops. The portal sends scancodes,
// the positions of the keys (keymap.ts): the target turns them into
// characters with the layout announced to it. Without one it uses its own,
// and an AZERTY keyboard types « q » for « a » on an English server.
//
// The values are the keyboard identifiers of Windows; the agent holds the
// same list (`PORTAL_LAYOUTS`, crates/ostena-rdp/src/keyboard.rs) and
// announces nothing for a value out of it.

/** No layout announced: the target keeps its own. */
export const SERVER_LAYOUT = 0;

/** The layouts offered, by Windows identifier. */
export const LAYOUTS = [
  0x040c, 0x080c, 0x100c, 0x1009, 0x0409, 0x20409, 0x0809, 0x0407, 0x0807, 0x040a, 0x0410, 0x0816,
] as const;
export type Layout = (typeof LAYOUTS)[number];

/** Whether `value` is a layout offered, or the one of the server. */
export function isLayout(value: number): value is Layout | typeof SERVER_LAYOUT {
  return value === SERVER_LAYOUT || (LAYOUTS as readonly number[]).includes(value);
}

/** What a few keys type, by layout: every mark must match. In order: the
 *  most particular first. */
const MARKS: readonly [Layout, Record<string, string>][] = [
  [0x080c, { KeyQ: "a", KeyW: "z", Backslash: "µ" }],
  [0x040c, { KeyQ: "a", KeyW: "z", Semicolon: "m" }],
  [0x100c, { KeyY: "z", Semicolon: "é" }],
  [0x0807, { KeyY: "z", Semicolon: "ö", Minus: "'" }],
  [0x0407, { KeyY: "z", Semicolon: "ö", Minus: "ß" }],
  [0x1009, { KeyQ: "q", KeyY: "y", Slash: "é" }],
  [0x040a, { KeyQ: "q", KeyY: "y", Semicolon: "ñ", Equal: "¡" }],
  [0x0410, { KeyQ: "q", KeyY: "y", Semicolon: "ò" }],
  [0x0816, { KeyQ: "q", KeyY: "y", Semicolon: "ç", Quote: "º" }],
  [0x0809, { KeyQ: "q", KeyY: "y", Semicolon: ";", BracketLeft: "[", Backslash: "#" }],
  [0x0409, { KeyQ: "q", KeyY: "y", Semicolon: ";", BracketLeft: "[", Backslash: "\\" }],
];

/** The layout a language is typed with, when it leaves little doubt. */
const LANGUAGES: Record<string, Layout> = {
  fr: 0x040c,
  "fr-fr": 0x040c,
  "fr-be": 0x080c,
  "fr-ch": 0x100c,
  "fr-ca": 0x1009,
  en: 0x0409,
  "en-us": 0x0409,
  "en-gb": 0x0809,
  de: 0x0407,
  "de-de": 0x0407,
  "de-at": 0x0407,
  "de-ch": 0x0807,
  es: 0x040a,
  "es-es": 0x040a,
  it: 0x0410,
  "it-it": 0x0410,
  "pt-pt": 0x0816,
};

/** The layout of the keyboard: read from what its keys type when the
 *  browser tells (`map`), guessed from the first language of the browser
 *  otherwise. In doubt, the one of the server. */
export function deduce(map: ReadonlyMap<string, string> | null, language: string): number {
  if (map !== null && map.size > 0) {
    const found = MARKS.find(([, keys]) => Object.entries(keys).every(([code, typed]) => map.get(code) === typed));
    return found?.[0] ?? SERVER_LAYOUT;
  }
  return LANGUAGES[language.toLowerCase()] ?? SERVER_LAYOUT;
}

/** The Keyboard Map API: Chromium only, absent from the types. */
interface KeyboardMap {
  getLayoutMap?: () => Promise<ReadonlyMap<string, string>>;
}

/** The layout of the keyboard of this browser, as far as it can tell. */
export async function detectLayout(): Promise<number> {
  const keyboard = (navigator as Navigator & { keyboard?: KeyboardMap }).keyboard;
  let map: ReadonlyMap<string, string> | null = null;
  try {
    map = (await keyboard?.getLayoutMap?.()) ?? null;
  } catch {
    // Refused by the browser: the language is left.
  }
  return deduce(map, navigator.language);
}
