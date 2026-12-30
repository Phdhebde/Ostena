// The destinations of the home page (ADR-0037): one per account of a
// resource, shown by its display name, opened by its technical name.
import type { AccessProtocol, CatalogAccess, CatalogItem, Desktop } from "./api";

/** What the user opens: names to decide and reach, and the one to show. */
export interface Target {
  resource: string;
  account: string;
  protocol: AccessProtocol;
  name: string;
  /** Web in an isolated browser (ADR-0013): a session of this page. */
  isolated?: boolean;
  /** An application that trusts Ostena: opened at its own address, which
   *  sends the browser back (ADR-0047). */
  startUrl?: string;
}

/** Where the passage starts from, in the window. */
export interface Point {
  x: number;
  y: number;
}

/** The name shown for a resource. */
export const nameOf = (r: { resource: string; display_name?: string }) => r.display_name ?? r.resource;

/** The technical name, always shown before and during a session. */
export const techOf = (r: { resource: string; account: string }) => `${r.account}@${r.resource}`;

/** Bounds of a desktop side (the core refuses beyond). */
const DESKTOP_MIN = 200;
const DESKTOP_MAX = 8192;

/** The height of the band of a session, above the desktop (app.css). */
const BAND = 64;

/** The desktop asked for RDP or an isolated browser: the room the page gives it, in CSS pixels,
 *  within the bounds of the core (even width). */
export function desktopSize(): Desktop {
  const clamp = (v: number) => Math.max(DESKTOP_MIN, Math.min(DESKTOP_MAX, Math.floor(v)));
  return {
    width: clamp(document.documentElement.clientWidth) & ~1,
    height: clamp(window.innerHeight - BAND),
  };
}

/** Whether it opens in a tab of its own, under its own origin (ADR-0030):
 *  its session has a journal, not a screen. */
export const inTab = (target: { protocol: string; isolated?: boolean }) =>
  target.protocol === "web" && target.isolated !== true;

/** The centre of the element clicked: the passage opens from there, with
 *  the keyboard too. */
export function centreOf(event: Event): Point {
  const box = (event.currentTarget as HTMLElement).getBoundingClientRect();
  return { x: Math.round(box.left + box.width / 2), y: Math.round(box.top + box.height / 2) };
}

const ORDER: readonly AccessProtocol[] = ["rdp", "vnc", "ssh", "web"];

/** Whether it opens now, from here. */
export const opensNow = (a: CatalogAccess): boolean => a.window_closed !== true && a.elsewhere !== true;

/** Whether only another network opens it (ADR-0064): asking changes
 *  nothing. */
export const isAway = (item: CatalogItem): boolean => item.accesses.every((a) => a.elsewhere === true);

/** What a click on the destination does: the access the browser opens,
 *  one for a native client only, or none open now. */
export function mainAccess(item: CatalogItem): CatalogAccess | null {
  const open = item.accesses.filter(opensNow);
  const inBrowser = open
    .filter((a) => a.browser)
    .sort((a, b) => ORDER.indexOf(a.protocol) - ORDER.indexOf(b.protocol));
  return inBrowser[0] ?? open[0] ?? null;
}

/** Lower case without accents, to look for a name as it is said. */
export const plain = (s: string) =>
  s
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .toLowerCase();

/** Whether every word of `query` is in a name of `item`. */
export function matches(item: CatalogItem, query: string): boolean {
  const text = plain(`${nameOf(item)} ${techOf(item)}`);
  return plain(query)
    .split(/\s+/)
    .every((word) => text.includes(word));
}

/** The destinations, the last ones opened first. `opened` lists the
 *  sessions of the user, most recent first. */
export function byLastUse<T extends { resource: string; account: string }>(
  items: readonly T[],
  opened: readonly { resource: string; account: string }[],
): T[] {
  const rank = new Map<string, number>();
  for (const s of opened) {
    const key = techOf(s);
    if (!rank.has(key)) {
      rank.set(key, rank.size);
    }
  }
  const of = (i: T) => rank.get(techOf(i)) ?? Number.MAX_SAFE_INTEGER;
  return [...items].sort((a, b) => of(a) - of(b));
}
