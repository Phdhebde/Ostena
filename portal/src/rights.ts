// What the pages of the rights compute (ADR-0052, section 5): apart from
// them, so that it is tested without a browser.
import type { AccessVerdict, CheckedAccess, NewRight, Protocol, RightItem, RightsFilter } from "./api";
import type { Choice } from "./choices";

export const PROTOCOLS: readonly Protocol[] = ["ssh", "rdp", "vnc", "web"];
const DAY = 86_400;
/** A right ends soon within two weeks, as the core counts them. */
const SOON = 14 * DAY;

/** The end the core reserves for what has none, where it is sent. */
export const NO_END = 253_402_300_799;

export const FILTERS: readonly RightsFilter[] = ["all", "soon", "single", "unused", "powerful"];

export const endsSoon = (r: RightItem, now: number): boolean =>
  r.effect === "allow" && r.valid_until !== undefined && r.valid_until <= now + SOON;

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
    return unique([...held, ...functions, ...(functions.includes("drive-redirection") ? ["transfer"] : [])]);
  }
  const out = held.filter((f) => !functions.includes(f));
  return functions.includes("transfer") ? out.filter((f) => f !== "drive-redirection") : out;
}

/** What a session allows, from the least to the most: a choice in one word,
 *  for whom does not want to read them all. */
export const LEVELS = ["least", "usual", "wide", "all"] as const;
export type Level = (typeof LEVELS)[number];

/** Every function of a level, whatever the protocol. */
export function functionsOf(level: Level): string[] {
  switch (level) {
    case "least":
      return [];
    case "usual":
      return [...CLIPBOARD];
    case "wide":
      return mainToggles(PROTOCOLS).flatMap((m) => m.functions);
    case "all":
      return unique([...functionsOf("wide"), ...fineFunctions(PROTOCOLS)]);
  }
}

const sameSet = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x) => b.includes(x));

/** The levels that differ for these protocols: copying means nothing in a
 *  terminal, whose clipboard is the one of the workstation. */
export function levelsFor(protocols: readonly Protocol[]): Level[] {
  const shown: Level[] = [];
  let last: string[] | null = null;
  for (const level of LEVELS) {
    const own = meaningful(functionsOf(level), protocols);
    if (last === null || !sameSet(last, own)) {
      shown.push(level);
    }
    last = own;
  }
  return shown;
}

/** The level that `held` is, if it is one of them. */
export const levelOf = (held: readonly string[], protocols: readonly Protocol[]): Level | undefined =>
  levelsFor(protocols).find((l) => sameSet(meaningful(functionsOf(l), protocols), meaningful(held, protocols)));

/** The right in place for the same subject, target and effect: giving again
 *  would only add a line. */
export const inPlace = (rights: readonly RightItem[], wanted: NewRight): RightItem | undefined =>
  rights.find(
    (r) =>
      r.effect === wanted.effect &&
      r.subject.id === (wanted.user ?? wanted.user_group) &&
      r.target.id === (wanted.account ?? wanted.account_group),
  );

/** The same right with another end, in its place. */
export function withEnd(r: RightItem, valid_until: number | undefined): NewRight {
  return {
    ...(r.subject.kind === "user" ? { user: r.subject.id } : { user_group: r.subject.id }),
    ...(r.target.kind === "account" ? { account: r.target.id } : { account_group: r.target.id }),
    protocols: r.protocols,
    effect: r.effect === "allow" ? "allow" : "deny",
    ...(r.effect === "allow" ? { functions: r.functions } : {}),
    ...(r.schedule === undefined ? {} : { schedule: r.schedule }),
    ...(r.network === undefined ? {} : { network: r.network }),
    ...(r.on_request ? { on_request: true } : {}),
    ...(valid_until === undefined ? {} : { valid_until }),
    ...(r.max_session_secs === undefined ? {} : { max_session_secs: r.max_session_secs }),
    replaces: r.id,
  };
}

/** One end of the map: who, or where. */
export interface Node {
  id: string;
  kind: "user" | "group" | "account";
  name: string;
  hint: string;
  /** What to draw for a destination. */
  protocol?: Protocol;
}
/** From a row of the left column to a row of the right one. */
export interface Link {
  from: number;
  to: number;
  effect: "allow" | "deny";
  /** Not at any moment nor from anywhere: hours, a network, or someone who
   *  agrees. */
  partial: boolean;
}

/** Those who hold these rights, each once, in the order of the list. */
export function subjectsOf(rights: readonly RightItem[]): Node[] {
  const all = new Map<string, Node>();
  for (const { subject: s } of rights) {
    all.set(s.id, { id: s.id, kind: s.kind, name: s.display_name, hint: s.name });
  }
  return [...all.values()];
}

/** The destinations `subjects` lead to, the most shared first and `most`
 *  of them, and the links between the two columns. */
export function mapOf(
  rights: readonly RightItem[],
  subjects: readonly Node[],
  most: number,
): { targets: Node[]; links: Link[]; others: number } {
  const rows = new Map(subjects.map((s, i) => [s.id, i]));
  const led = new Map<string, { node: Node; rights: RightItem[] }>();
  for (const r of rights) {
    if (rows.has(r.subject.id)) {
      const { id, kind, name, display_name, account } = r.target;
      const one = led.get(id) ?? {
        node: { id, kind, name: display_name ?? name, hint: account ?? "", ...(r.protocols[0] ? { protocol: r.protocols[0] } : {}) },
        rights: [],
      };
      one.rights.push(r);
      led.set(id, one);
    }
  }
  const people = (one: { rights: RightItem[] }) => new Set(one.rights.map((r) => r.subject.id)).size;
  const sorted = [...led.values()].sort((a, b) => people(b) - people(a));
  const shown = sorted.slice(0, most);
  // Near those who go there: the lines cross less.
  const middle = (one: { rights: RightItem[] }) =>
    one.rights.reduce((sum, r) => sum + (rows.get(r.subject.id) ?? 0), 0) / one.rights.length;
  shown.sort((a, b) => middle(a) - middle(b));
  const links = shown.flatMap((one, to) =>
    one.rights.map((r) => ({
      from: rows.get(r.subject.id) ?? 0,
      to,
      effect: r.effect === "allow" ? ("allow" as const) : ("deny" as const),
      partial: r.on_request || r.schedule !== undefined || r.network !== undefined,
    })),
  );
  return { targets: shown.map((one) => one.node), links, others: sorted.length - shown.length };
}

export const protocolsOf = (way: string): Protocol[] => PROTOCOLS.filter((p) => way.split("+").includes(p));

/** Those chosen on another page, to give them accesses: taken once. */
let chosen: Choice[] = [];
export function choosePeople(people: readonly Choice[]): void {
  chosen = [...people];
}
export function chosenPeople(): Choice[] {
  const taken = chosen;
  chosen = [];
  return taken;
}

/** What the address asks of the pages of the rights. */
export type Page =
  | { kind: "list"; filter?: RightsFilter }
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
  const filter = FILTERS.find((f) => f === kind);
  return { kind: "list", ...(filter === undefined ? {} : { filter }) };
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

/** A network as it is typed: its name in the letters the core takes, its
 *  prefixes one by one. An address alone is a prefix of one address, and
 *  `10.2.0.1/16` is the network it is in. What cannot be read is left out
 *  of the prefixes and told in `wrong`. */
export function networkOf(name: string, text: string): { name: string; prefixes: string[]; wrong: string[] } {
  const prefixes: string[] = [];
  const wrong: string[] = [];
  for (const typed of text.split(/[\s,;]+/).filter((x) => x !== "")) {
    const prefix = typed.includes(":") ? prefix6(typed) : prefix4(typed);
    if (prefix === null) {
      wrong.push(typed);
    } else if (!prefixes.includes(prefix)) {
      prefixes.push(prefix);
    }
  }
  const slug = name
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[._-]+|-+$/g, "")
    .slice(0, 63);
  return { name: slug, prefixes, wrong };
}

function prefix4(typed: string): string | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(typed);
  const length = Number(m?.[5] ?? 32);
  const parts = m?.slice(1, 5).map(Number) ?? [];
  if (m === null || length > 32 || parts.some((p) => p > 255)) {
    return null;
  }
  const kept = parts.map((p, i) => p & (0xff00 >> Math.max(0, Math.min(8, length - 8 * i))) & 0xff);
  return `${kept.join(".")}/${length}`;
}

/** Only its form: the core reads it. */
function prefix6(typed: string): string | null {
  const m = /^([0-9a-f:.]{2,45})(?:\/(\d{1,3}))?$/i.exec(typed);
  return m === null || Number(m[2] ?? 128) > 128 ? null : `${(m[1] ?? "").toLowerCase()}/${m[2] ?? "128"}`;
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
