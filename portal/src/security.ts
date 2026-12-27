// What the security page makes of the numbers of the core (ADR-0060): the
// questions that someone in charge of security asks, each with its answer
// and where to see more. Apart from the page, so that it is tested without
// a browser. Nothing here is a verdict: `wait` is "worth a look".
import type { AdminView } from "./admin-nav";
import type { SecurityState } from "./api";

/** More people than this who may do everything are worth a look. */
export const MANY_ADMINISTRATORS = 3;
/** So is a review this old. */
export const REVIEWED_WITHIN_DAYS = 183;
const DAY = 86_400;

/** `none`: there is nothing to answer about. */
export type Tone = "good" | "wait" | "none";
export interface Question {
  /** Its texts: `security.<kind>`, `security.<kind>.<answer>`. */
  kind: string;
  tone: Tone;
  answer: string;
  /** What the answer counts, for its plural, then its other numbers. */
  count: number;
  numbers: Readonly<Record<string, number>>;
  /** An instant that the answer tells, Unix seconds. */
  when?: number;
  /** Where to see more. */
  view: AdminView;
  href: string;
}

/** The questions: those worth a look first, in the same order otherwise. */
export function questionsOf(s: SecurityState): Question[] {
  const all: Question[] = [];
  const ask = (kind: string, view: AdminView, page: string, tone: Tone, answer: string, count: number, numbers = {}, when?: number) =>
    all.push({ kind, view, href: `#${view}${page}`, tone, answer, count, numbers, ...(when === undefined ? {} : { when }) });

  const { full, total } = s.administrators;
  ask("administrators", "administrators", "", full > MANY_ADMINISTRATORS ? "wait" : "good", "count", full, { others: total - full });

  const { powerful, unused } = s.accesses;
  ask("powerful", "rights", powerful > 0 ? "/powerful" : "", powerful > 0 ? "wait" : "good", powerful > 0 ? "some" : "none", powerful);
  ask("unused", "rights", unused > 0 ? "/unused" : "", unused > 0 ? "wait" : "good", unused > 0 ? "some" : "none", unused, { total: s.accesses.total });

  const { waiting, last_closed_at: last } = s.reviews;
  const old = last === undefined || last < s.at - REVIEWED_WITHIN_DAYS * DAY;
  if (s.accesses.total === 0) {
    ask("reviewed", "campaigns", "", "none", "nothing", 0);
  } else if (waiting > 0) {
    ask("reviewed", "campaigns", "", "wait", "waiting", waiting);
  } else {
    ask("reviewed", "campaigns", "", old ? "wait" : "good", last === undefined ? "never" : "last", 0, {}, last);
  }

  const { active, inactive } = s.people;
  ask("inactive", "people", inactive > 0 ? "/inactive" : "", inactive > 0 ? "wait" : "good", inactive > 0 ? "some" : "none", inactive, { active });

  const { opened, waiting: unread } = s.emergencies;
  ask("emergencies", "emergencies", "", unread > 0 ? "wait" : "good", unread > 0 ? "waiting" : opened > 0 ? "read" : "none", unread > 0 ? unread : opened);

  const { ended, recorded } = s.sessions;
  const missing = Math.max(0, ended - recorded);
  ask(
    "recorded",
    "audit",
    "",
    ended === 0 ? "none" : missing > 0 ? "wait" : "good",
    ended === 0 ? "nothing" : missing > 0 ? "missing" : "all",
    missing > 0 ? missing : ended,
    { ended },
  );

  const v = s.vault;
  if (!v.configured) {
    ask("vault", "vault", "", "none", "absent", 0);
  } else if (!v.answered) {
    ask("vault", "vault", "", "wait", "silent", v.total);
  } else {
    const some = v.attention > 0;
    ask("vault", "vault", some ? "/attention" : "", some ? "wait" : "good", some ? "some" : "none", some ? v.attention : v.total);
  }

  const j = s.journal;
  const broken = j.incidents > 0;
  const late = j.unsigned > 0 || j.signed_at === undefined;
  ask(
    "journal",
    "journal",
    "",
    broken || late ? "wait" : "good",
    broken ? "incidents" : late ? "unsigned" : "signed",
    broken ? j.incidents : j.unsigned,
    {},
    j.signed_at,
  );
  return [...all.filter((q) => q.tone === "wait"), ...all.filter((q) => q.tone !== "wait")];
}

/** The local time that a field `datetime-local` holds for an instant. */
export function fieldOf(at: Date): string {
  const two = (n: number) => String(n).padStart(2, "0");
  return `${at.getFullYear()}-${two(at.getMonth() + 1)}-${two(at.getDate())}T${two(at.getHours())}:${two(at.getMinutes())}`;
}
