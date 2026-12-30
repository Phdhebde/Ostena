// What the journal of the administration computes (ADR-0055): apart from
// its page, so that it is tested without a browser.
import type {
  JournalAnswer,
  JournalBucket,
  JournalEntry,
  JournalFacet,
  JournalField,
  JournalFilter,
  JournalRequest,
  JournalSummary,
  JournalTopic,
} from "./api";
import { dayStart } from "./search.ts";

/** The topics, in the order of the page. */
export const TOPICS: readonly JournalTopic[] = [
  "people",
  "rights",
  "destinations",
  "gateways",
  "vault",
  "system",
  "logins",
  "sessions",
  "reads",
];

/** The facets, in the order of the page. */
export const FACETS: readonly JournalFacet[] = ["outcome", "topic", "event", "actor", "target", "source"];

/** Most filters of a request, as the core checks them. */
export const MAX_FILTERS = 16;

export type Period = "quarter" | "hour" | "day" | "week" | "month" | "all" | "days" | "span";
/** Those of the list; `span` comes from the chart or from an entry. */
export const PERIODS: readonly Period[] = ["quarter", "hour", "day", "week", "month", "all", "days"];

/** A filter as the page shows it: the name of what is an identifier. */
export interface Filter extends JournalFilter {
  label?: string;
}

/** What the page asks. */
export interface JournalForm {
  filters: Filter[];
  query: string;
  period: Period;
  /** With `days`: `YYYY-MM-DD`, both included; empty for no bound. */
  from: string;
  until: string;
  /** With `span`: Unix seconds, the end excluded. */
  span: { from: number; until: number } | null;
  background: boolean;
}

const BACK: Readonly<Record<string, number>> = {
  quarter: 900,
  hour: 3_600,
  day: 86_400,
  week: 7 * 86_400,
  month: 30 * 86_400,
};

/** The request of the form, without what is empty. */
export function askedBy(form: JournalForm, now: Date): JournalRequest {
  const request: JournalRequest = {};
  if (form.filters.length > 0) {
    request.filters = form.filters.map(({ on, value, not }) => (not ? { on, value, not } : { on, value }));
  }
  if (form.query.trim() !== "") {
    request.query = form.query.trim();
  }
  const back = BACK[form.period];
  let from: number | undefined;
  let until: number | undefined;
  if (back !== undefined) {
    from = Math.floor(now.getTime() / 1000) - back;
  } else if (form.period === "days") {
    from = dayStart(form.from);
    until = dayStart(form.until, 1);
  } else if (form.period === "span" && form.span !== null) {
    ({ from, until } = form.span);
  }
  if (from !== undefined) {
    request.from = from;
  }
  if (until !== undefined) {
    request.until = until;
  }
  if (form.background) {
    request.background = true;
  }
  return request;
}

const same = (a: JournalFilter, b: JournalFilter) => a.on === b.on && a.value === b.value;

/** The filters with `filter` more, which replaces the one on the same value;
 *  the same one again takes it away. */
export function toggled(filters: readonly Filter[], filter: Filter): Filter[] {
  const others = filters.filter((f) => !same(f, filter));
  const there = filters.some((f) => same(f, filter) && Boolean(f.not) === Boolean(filter.not));
  return there ? others : [...others, filter];
}

/** The searches at hand: the filters that each one sets. */
const topics = (...values: JournalTopic[]): Filter[] => values.map((value) => ({ on: "topic", value }));
const events = (...values: string[]): Filter[] => values.map((value) => ({ on: "event", value }));
export const PRESETS = {
  all: [],
  problems: [
    { on: "outcome", value: "refused" },
    { on: "outcome", value: "failure" },
  ],
  sensitive: events(
    "user.role_granted",
    "emergency.opened",
    "emergency.refused",
    "checkout.shown",
    "login.locked",
    "web_session.source_changed",
    "config.waiver",
    "admin.role_cumulation_used",
    "access.session_cut",
    "recording.viewed",
    "audit.events_lost",
    "audit.break_acknowledged",
    "audit.exported",
    "user.factors_erased",
    "federation.code_replayed",
    "agent.enrolled",
  ),
  logins: topics("logins"),
  sessions: topics("sessions"),
  changes: topics("people", "rights", "destinations", "gateways", "vault", "system"),
  rights: topics("rights"),
  reads: topics("reads"),
} satisfies Record<string, Filter[]>;
export type Preset = keyof typeof PRESETS;

/** The search at hand that these filters are, if they are one. */
export const presetOf = (filters: readonly Filter[]): Preset | undefined =>
  (Object.keys(PRESETS) as Preset[]).find((name) => {
    const own: readonly Filter[] = PRESETS[name];
    return own.length === filters.length && own.every((f) => filters.some((g) => same(f, g) && !g.not));
  });

/** What an entry says for a facet, to filter by it. */
export function valueFor(entry: JournalEntry, on: JournalFacet): Filter | undefined {
  const { actor } = entry;
  const value = {
    topic: entry.topic,
    event: entry.event,
    outcome: entry.outcome,
    actor: actor.id ?? actor.name,
    target: entry.target,
    source: entry.source,
  }[on];
  if (value === undefined) {
    return undefined;
  }
  return on === "actor" && actor.id !== undefined && actor.name !== undefined
    ? { on, value, label: actor.name }
    : { on, value };
}

/** The columns of the chart, those that hold nothing included. */
export function columnsOf(summary: JournalSummary): JournalBucket[] {
  const { start, end, width, buckets } = summary;
  const placeOf = (at: number) => Math.floor((at - start) / width);
  const count = Math.max(1, Math.ceil((end - start) / width), placeOf(buckets.at(-1)?.at ?? start) + 1);
  const held = new Map(buckets.map((b) => [placeOf(b.at), b]));
  return Array.from({ length: count }, (_, i) => held.get(i) ?? { at: start + i * width, success: 0, refused: 0, failure: 0 });
}

/** Most columns before the chart is asked for again, with wider ones. */
const MAX_COLUMNS = 120;

/** The counts with these new entries, all of which pass the filters. */
export function countedIn(summary: JournalSummary, fresh: readonly JournalEntry[]): JournalSummary {
  const buckets = new Map(summary.buckets.map((b) => [b.at, { ...b }]));
  const facets = summary.facets.map((f) => ({ ...f, values: f.values.map((v) => ({ ...v })) }));
  let { end } = summary;
  for (const entry of fresh) {
    const place = Math.max(0, Math.floor((entry.at - summary.start) / summary.width));
    const at = summary.start + place * summary.width;
    const bucket = buckets.get(at) ?? { at, success: 0, refused: 0, failure: 0 };
    bucket[entry.outcome] += 1;
    buckets.set(at, bucket);
    end = Math.max(end, entry.at + 1);
    for (const facet of facets) {
      const own = valueFor(entry, facet.on);
      const known = facet.values.find((v) => v.value === own?.value);
      if (known !== undefined) {
        known.count += 1;
      } else if (own !== undefined && facet.others === undefined) {
        facet.values.push({ value: own.value, count: 1, ...(own.label === undefined ? {} : { label: own.label }) });
      }
    }
  }
  for (const facet of facets) {
    facet.values.sort((a, b) => b.count - a.count);
  }
  return {
    ...summary,
    end,
    total: summary.total + fresh.length,
    buckets: [...buckets.values()].sort((a, b) => a.at - b.at),
    facets,
  };
}

/** The answer shown, with what came since it; `null` if too much came: the
 *  page then asks for everything again. */
export function followed(shown: JournalAnswer, since: JournalAnswer): JournalAnswer | null {
  if (since.next !== undefined) {
    return null;
  }
  if (since.entries.length === 0) {
    return { ...shown, tip: since.tip };
  }
  const entries = [...since.entries, ...shown.entries];
  if (shown.summary === undefined) {
    return { ...shown, tip: since.tip, entries };
  }
  const summary = countedIn(shown.summary, since.entries);
  return (summary.end - summary.start) / summary.width > MAX_COLUMNS ? null : { ...shown, tip: since.tip, entries, summary };
}

/** A table as a CSV file: a cell that a spreadsheet would take for a formula
 *  is made text. */
export function csvOf(rows: readonly (readonly string[])[], separator: string): string {
  const cell = (text: string) => {
    const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
    return /["\r\n;,]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
  };
  return `\ufeff${rows.map((row) => row.map(cell).join(separator)).join("\r\n")}\r\n`;
}

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/** The fields that name what an event is about, the clearest first. */
const ABOUT = [
  "right_id",
  "rule_id",
  "user_id",
  "display_name",
  "name",
  "user_group_id",
  "user_group",
  "role",
  "account_id",
  "account",
  "resource_id",
  "resource",
  "account_group",
  "account_group_id",
  "host",
  "group_id",
  "agent_id",
  "schedule",
  "network",
  "farm_member",
  "identity_source",
  "scim_client",
  "option",
];

/** Who and what an entry is about, to read next to its title: names, never
 *  identifiers, each once, without who did it; `say` puts a value in words. */
export function aboutOf(entry: JournalEntry, say = (f: JournalField) => f.value ?? ""): string[] {
  const found: string[] = [];
  for (const name of ABOUT) {
    const field = entry.fields.find((f) => f.name === name);
    const value = field?.value;
    if (value === undefined || value === "" || UUID.test(value) || field?.id === entry.actor.id && field?.id !== undefined) {
      continue;
    }
    // `root@srv-lab01` says `root` and `srv-lab01` already.
    if (!found.some((f) => f.split(/, |@/).includes(value) || f.split(", ").includes(value))) {
      found.push(field === undefined ? value : say(field));
    }
  }
  return found.slice(0, 3);
}

/** The fields to show for an entry: a name written beside its identifier is
 *  shown once, `root` not at all next to `root@srv-lab01`. */
export function detailsOf(entry: JournalEntry): JournalField[] {
  return entry.fields.filter(({ name, value }) => {
    const twin = entry.fields.find((f) => f.name === `${name}_id`)?.value;
    return value === undefined || twin === undefined || !(twin === value || twin.startsWith(`${value}@`));
  });
}

/** Who acted from the command line of the server, by its system account. */
export const onServer = (name: string): string | undefined => /^(?:peer|uid):(.+)$/.exec(name)?.[1];

/** How a value is read. */
export type Reading = "time" | "duration" | "yesno" | "code" | "word" | "text";

const TIMES = new Set(["at", "not_after", "valid_from", "valid_until", "locked_until", "window_until", "purged_before", "backup_time"]);
const CODES = new Set(["code", "advice"]);
const WORDS = new Set(["channel", "custody", "role", "roles", "topics"]);

export function readingOf(field: JournalField): Reading {
  const { name, value = "" } = field;
  if (/^\d+$/.test(value) && value !== "0") {
    if (TIMES.has(name) || name.endsWith("_at")) {
      return "time";
    }
    if (name.endsWith("_secs")) {
      return "duration";
    }
  }
  if (value === "true" || value === "false") {
    return "yesno";
  }
  return CODES.has(name) ? "code" : WORDS.has(name) ? "word" : "text";
}

/** Unix seconds, of a time the core wrote in seconds or in milliseconds. */
export const secondsOf = (value: string): number => {
  const n = Number(value);
  return n > 100_000_000_000 ? Math.floor(n / 1000) : n;
};

/** The entries by day of the calendar of the browser, in their order. */
export function byDay(entries: readonly JournalEntry[]): { day: string; at: number; entries: JournalEntry[] }[] {
  const days: { day: string; at: number; entries: JournalEntry[] }[] = [];
  for (const entry of entries) {
    const day = new Date(entry.at * 1000).toDateString();
    const last = days.at(-1);
    if (last?.day === day) {
      last.entries.push(entry);
    } else {
      days.push({ day, at: entry.at, entries: [entry] });
    }
  }
  return days;
}
