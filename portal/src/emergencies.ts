// What the pages of the emergency accesses compute (ADR-0039, section 11):
// apart from them, so that it is tested without a browser.
import type { CatalogAccess, CatalogItem, EmergencyItem } from "./api";

/** The accesses of a destination that open at once in an emergency: closed
 *  now, under a rule that allows it. */
export function offered(item: CatalogItem): CatalogAccess[] {
  return item.accesses.filter((a) => a.window_closed === true && a.emergency_secs !== undefined);
}

/** Those a review still waits for, the late ones first, then by date due;
 *  one still open is there too, to be ended. */
export function toReview(items: readonly EmergencyItem[]): EmergencyItem[] {
  return items
    .filter((e) => e.state !== "reviewed")
    .sort((a, b) => Number(b.overdue) - Number(a.overdue) || a.review_due_at - b.review_due_at);
}

/** The reviewed ones, the last opened first. */
export function reviewed(items: readonly EmergencyItem[]): EmergencyItem[] {
  return items.filter((e) => e.state === "reviewed").sort((a, b) => b.opened_at - a.opened_at);
}
