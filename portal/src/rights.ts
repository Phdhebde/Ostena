// What the pages of the rights compute (ADR-0052, section 5): apart from
// them, so that it is tested without a browser.
import type { AccessVerdict, CheckedAccess, Protocol, RightItem } from "./api";

export const PROTOCOLS: readonly Protocol[] = ["ssh", "rdp", "vnc", "web"];
const DAY = 86_400;
/** A right ends soon within two weeks. */
const SOON = 14 * DAY;

/** The end the core reserves for what has none, where it is sent. */
export const NO_END = 253_402_300_799;

export type RightsFilter = "all" | "soon" | "single" | "unused";
export const FILTERS: readonly RightsFilter[] = ["all", "soon", "single", "unused"];

export const endsSoon = (r: RightItem, now: number): boolean =>
  r.effect === "allow" && r.valid_until !== undefined && r.valid_until <= now + SOON;

const plain = (text: string) => text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();

/** The rights that `filter` shows, and that hold every word of `search`. */
export function shownRights(rights: readonly RightItem[], filter: RightsFilter, search: string, now: number): RightItem[] {
  const words = plain(search)
    .split(/\s+/)
    .filter((w) => w !== "");
  return rights.filter((r) => {
    const kept =
      filter === "all" ||
      (filter === "soon" && endsSoon(r, now)) ||
      (filter === "single" && r.subject.kind === "user") ||
      (filter === "unused" && r.effect === "allow" && r.last_used_at === undefined);
    const text = plain(
      [r.subject.name, r.subject.display_name, r.target.name, r.target.display_name ?? "", r.target.account ?? ""].join(" "),
    );
    return kept && words.every((w) => text.includes(w));
  });
}

/** What may be allowed during a session: a word of the page, the functions
 *  it stands for, by protocol. The first ones are what people ask for. */
export interface Toggle {
  word: string;
  functions: readonly string[];
}
const CLIPBOARD = ["clipboard-to-target", "clipboard-from-target"];
const MAIN: readonly { word: string; of: Partial<Record<Protocol, readonly string[]>> }[] = [
  { word: "write", of: { web: ["write"] } },
  { word: "clipboard", of: { rdp: CLIPBOARD, vnc: CLIPBOARD, web: CLIPBOARD } },
  { word: "files", of: { ssh: ["transfer"], rdp: ["drive-redirection", "transfer"], web: ["upload", "download"] } },
];
/** The finer ones: one way only, the tunnels. */
const FINE: Readonly<Record<Protocol, readonly string[]>> = {
  ssh: ["port-forwarding", "agent-forwarding", "x11-forwarding"],
  rdp: CLIPBOARD,
  vnc: CLIPBOARD,
  web: [...CLIPBOARD, "upload", "download"],
};

const unique = (items: readonly string[]) => [...new Set(items)];

export function mainToggles(protocols: readonly Protocol[]): Toggle[] {
  return MAIN.map((m) => ({ word: m.word, functions: unique(protocols.flatMap((p) => m.of[p] ?? [])) })).filter(
    (m) => m.functions.length > 0,
  );
}

export const fineFunctions = (protocols: readonly Protocol[]): string[] => unique(protocols.flatMap((p) => FINE[p]));

/** The functions of `held` that mean something with `protocols`: the core
 *  refuses the others. */
export function meaningful(held: readonly string[], protocols: readonly Protocol[]): string[] {
  const known = new Set([...mainToggles(protocols).flatMap((m) => m.functions), ...fineFunctions(protocols)]);
  return unique(held).filter((f) => known.has(f));
}

export const holds = (held: readonly string[], functions: readonly string[]): boolean =>
  functions.every((f) => held.includes(f));

/** `held` with `functions` put in or taken out. The drives of the
 *  workstation do nothing without the transfer of files. */
export function toggled(held: readonly string[], functions: readonly string[], on: boolean): string[] {
  if (on) {
    return unique([...held, ...functions]);
  }
  const out = held.filter((f) => !functions.includes(f));
  return functions.includes("transfer") ? out.filter((f) => f !== "drive-redirection") : out;
}

/** The ways offered to a destination: each protocol, and all at once. */
export function ways(protocols: readonly Protocol[], current: readonly Protocol[] = []): string[] {
  const known = PROTOCOLS.filter((p) => protocols.includes(p));
  const all: string[] = [...known];
  for (const more of [known, PROTOCOLS.filter((p) => current.includes(p))]) {
    const way = more.join("+");
    if (way !== "" && !all.includes(way)) {
      all.push(way);
    }
  }
  return all;
}

export const protocolsOf = (way: string): Protocol[] => PROTOCOLS.filter((p) => way.split("+").includes(p));

/** What the address asks of the pages of the rights. */
export type Page =
  | { kind: "list" }
  | { kind: "new"; subject?: { kind: "user" | "group"; id: string }; resource?: string }
  | { kind: "edit"; id: string }
  | { kind: "check"; user?: string; resource?: string };

export function pageOf(text: string): Page {
  const [kind, a, b, c] = text.split(":");
  if (kind === "new") {
    const subject = (a === "user" || a === "group") && b ? { kind: a, id: b } : undefined;
    return { kind, ...(subject === undefined ? {} : { subject }), ...(c ? { resource: c } : {}) } as Page;
  }
  if (kind === "edit" && a) {
    return { kind, id: a };
  }
  if (kind === "check") {
    return { kind, ...(a ? { user: a } : {}), ...(b ? { resource: b } : {}) };
  }
  return { kind: "list" };
}

const RANK: readonly AccessVerdict[] = ["allowed", "on_request", "outside_window", "suspended", "denied", "none"];

/** The access that answers the question best, if there is any. */
export function best(accesses: readonly CheckedAccess[]): CheckedAccess | null {
  return [...accesses].sort((x, y) => RANK.indexOf(x.verdict) - RANK.indexOf(y.verdict))[0] ?? null;
}

/** The days of a range, as the core writes them. */
export const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
export type Day = (typeof DAYS)[number];

/** One range of a window: its days, in order, and its hours. */
export interface Range {
  days: Day[];
  from: string;
  to: string;
}

/** Reads a range (`mon-fri/08:00-18:00`, `*` for every day). */
export function rangeOf(slot: string): Range | null {
  const [days, hours] = slot.split("/");
  const [from, to] = (hours ?? "").split("-");
  if (days === undefined || from === undefined || to === undefined) {
    return null;
  }
  if (days === "*") {
    return { days: [...DAYS], from, to };
  }
  const held = new Set<Day>();
  for (const part of days.split(",")) {
    const [first, last = first] = part.split("-");
    let i = DAYS.indexOf(first as Day);
    const end = DAYS.indexOf(last as Day);
    if (i < 0 || end < 0) {
      return null;
    }
    held.add(DAYS[i] as Day);
    while (i !== end) {
      i = (i + 1) % 7;
      held.add(DAYS[i] as Day);
    }
  }
  return { days: DAYS.filter((d) => held.has(d)), from, to };
}

/** Whether the days follow each other, three at least: "from … to …". */
export const following = (days: readonly Day[]): boolean =>
  days.length > 2 && DAYS.indexOf(days.at(-1) as Day) - DAYS.indexOf(days[0] as Day) === days.length - 1;

/** The window of days and hours chosen on the page: its range, and a name
 *  that is the same for the same hours. */
export function windowOf(days: readonly Day[], from: string, to: string): { name: string; slot: string } {
  const kept = DAYS.filter((d) => days.includes(d));
  const text = following(kept) ? `${kept[0]}-${kept.at(-1)}` : kept.join(",");
  return {
    name: `${text.replaceAll(",", ".")}-${from.replace(":", "")}-${to.replace(":", "")}`,
    slot: `${text}/${from}-${to}`,
  };
}

/** The last second of the local day `date` (`YYYY-MM-DD`), Unix time. */
export function endOfDay(date: string): number {
  return Math.floor(new Date(`${date}T23:59:59`).getTime() / 1000);
}

/** The local day of a Unix time, as a date field reads it. */
export function dateField(unix: number): string {
  const d = new Date(unix * 1000);
  const two = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}
