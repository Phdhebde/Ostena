// The search in the history (ADR-0046): what the form gives to the core.
import type { SearchRequest } from "./api.ts";

/** What the page asks. */
export interface SearchForm {
  query: string;
  everyone: boolean;
  reason: string;
  filter: string;
  /** Days of the calendar of the browser, `YYYY-MM-DD`, both included; empty
   *  for no bound. */
  from: string;
  until: string;
}

/** Bounds of a reason, as the core checks them. */
export const MIN_REASON = 10;
export const MAX_REASON = 256;
export const MAX_QUERY = 256;

/** The first second of a day, `later` days after it; `undefined` for an
 *  empty or impossible date. */
export function dayStart(day: string, later = 0): number | undefined {
  const parts = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (parts === null) {
    return undefined;
  }
  // By the calendar, not by 24 hours: a day may last 23 or 25 of them.
  const date = new Date(Number(parts[1]), Number(parts[2]) - 1, Number(parts[3]) + later);
  const time = Math.floor(date.getTime() / 1000);
  return Number.isSafeInteger(time) && time >= 0 ? time : undefined;
}

/** Whether the period ends before it starts. */
export function reversed(form: Pick<SearchForm, "from" | "until">): boolean {
  return form.from !== "" && form.until !== "" && form.from > form.until;
}

/** Whether the form can be sent. */
export function complete(form: SearchForm): boolean {
  const reason = [...form.reason.trim()].length;
  return (
    form.query.trim() !== "" &&
    !reversed(form) &&
    (!form.everyone || (reason >= MIN_REASON && reason <= MAX_REASON))
  );
}

/** The request of the form: without what is empty. */
export function requestOf(form: SearchForm): SearchRequest {
  const request: SearchRequest = { query: form.query.trim() };
  if (form.everyone) {
    request.everyone = true;
    request.reason = form.reason.trim();
  }
  if (form.filter.trim() !== "") {
    request.filter = form.filter.trim();
  }
  const from = dayStart(form.from);
  const until = dayStart(form.until, 1);
  if (from !== undefined) {
    request.from = from;
  }
  if (until !== undefined) {
    request.until = until;
  }
  return request;
}

/** Where the replay opens, ms: a little before the line, so that it is seen
 *  coming. */
export const replayFrom = (offset: number): number => Math.max(0, offset - 2000);
