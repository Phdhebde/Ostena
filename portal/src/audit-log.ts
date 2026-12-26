// What the journal of the administration computes (ADR-0055): apart from
// its page, so that it is tested without a browser.
import type { JournalEntry, JournalField, JournalRequest, JournalTopic } from "./api";
import { dayStart } from "./search.ts";

/** The topics, in the order of the page; without one, every change. */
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

export type Period = "all" | "today" | "week" | "month" | "days";
export const PERIODS: readonly Period[] = ["all", "today", "week", "month", "days"];

/** What the page asks. */
export interface JournalForm {
  topic: JournalTopic | "changes";
  query: string;
  period: Period;
  /** With `days`: `YYYY-MM-DD`, both included; empty for no bound. */
  from: string;
  until: string;
}

const BACK: Readonly<Record<string, number>> = { today: 0, week: 6, month: 29 };

/** The request of the form, without what is empty. */
export function askedBy(form: JournalForm, now: Date): JournalRequest {
  const request: JournalRequest = {};
  if (form.topic !== "changes") {
    request.topic = form.topic;
  }
  if (form.query.trim() !== "") {
    request.query = form.query.trim();
  }
  const back = BACK[form.period];
  const from =
    back === undefined
      ? form.period === "days"
        ? dayStart(form.from)
        : undefined
      : // By the calendar: a day may last 23 or 25 hours.
        Math.floor(new Date(now.getFullYear(), now.getMonth(), now.getDate() - back).getTime() / 1000);
  const until = form.period === "days" ? dayStart(form.until, 1) : undefined;
  if (from !== undefined) {
    request.from = from;
  }
  if (until !== undefined) {
    request.until = until;
  }
  return request;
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
const WORDS = new Set(["channel", "custody", "role", "roles"]);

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
